using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.Doorman.Configuration;
using Jellyfin.Plugin.Doorman.Oidc;
using Jellyfin.Plugin.Doorman.Services;
using Jellyfin.Plugin.Doorman.Store;
using Xunit;

namespace Jellyfin.Plugin.Doorman.Tests;

public class JwtValidatorTests
{
    private const string Iss = "https://idp.example.com";
    private const string Aud = "jellyfin";
    private static readonly RSA Key = RSA.Create(2048);

    private static JsonElement Jwks()
    {
        var p = Key.ExportParameters(false);
        var json = JsonSerializer.Serialize(new { keys = new[] { new { kty = "RSA", kid = "k1", use = "sig", n = JwtValidator.Base64UrlEncode(p.Modulus!), e = JwtValidator.Base64UrlEncode(p.Exponent!) } } });
        return JsonDocument.Parse(json).RootElement;
    }

    private static string Token(object payload, string alg = "RS256", RSA? key = null)
    {
        var h = JwtValidator.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(new { alg, kid = "k1", typ = "JWT" }));
        var b = JwtValidator.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
        var input = Encoding.ASCII.GetBytes(h + "." + b);
        var sig = alg == "none" ? Array.Empty<byte>() : (key ?? Key).SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return h + "." + b + "." + JwtValidator.Base64UrlEncode(sig);
    }

    private static object Claims(string aud = Aud, string iss = Iss, int expIn = 300, string nonce = "n1")
        => new { iss, aud, sub = "s1", nonce, exp = DateTimeOffset.UtcNow.AddSeconds(expIn).ToUnixTimeSeconds() };

    private static JsonElement Validate(string token, string? nonce = "n1")
        => JwtValidator.Validate(token, Jwks(), "secret", Iss, Aud, nonce, DateTimeOffset.UtcNow);

    [Fact]
    public void ValidTokenPasses() => Assert.Equal("s1", Validate(Token(Claims())).GetProperty("sub").GetString());

    [Fact]
    public void AlgNoneRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(), "none")));

    [Fact]
    public void OtherKeyRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(), key: RSA.Create(2048))));

    [Fact]
    public void TamperedPayloadRejected()
    {
        var parts = Token(Claims()).Split('.');
        parts[1] = JwtValidator.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(new { iss = Iss, aud = Aud, sub = "admin", nonce = "n1", exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds() }));
        Assert.Throws<OidcException>(() => Validate(string.Join('.', parts)));
    }

    [Fact]
    public void WrongAudienceRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(aud: "other"))));

    [Fact]
    public void WrongIssuerRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(iss: "https://evil.example.com"))));

    [Fact]
    public void ExpiredRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(expIn: -600))));

    [Fact]
    public void NonceMismatchRejected() => Assert.Throws<OidcException>(() => Validate(Token(Claims(nonce: "other"))));

    [Fact]
    public void HmacWithPublicKeyAsSecretRejected()
    {
        // Classic alg confusion: HS256 signed with something other than the client secret.
        var h = JwtValidator.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "HS256", typ = "JWT" }));
        var b = JwtValidator.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(Claims()));
        var sig = HMACSHA256.HashData(Key.ExportSubjectPublicKeyInfo(), Encoding.ASCII.GetBytes(h + "." + b));
        Assert.Throws<OidcException>(() => Validate(h + "." + b + "." + JwtValidator.Base64UrlEncode(sig)));
    }
}

public class MiscTests
{
    [Theory]
    [InlineData("ABCD-EFGH-JKMN-PQRS", "abcd-efgh-jkmn-pqrs")]
    [InlineData("abcdefghjkmnpqrs", "abcd-efgh-jkmn-pqrs")]
    [InlineData(" abcd efgh jkmn pqrs ", "abcd-efgh-jkmn-pqrs")]
    public void AppPasswordNormalizes(string input, string expected) => Assert.Equal(expected, AppPasswordFormat.Normalize(input));

    [Fact]
    public void AppPasswordGenerateFormat()
        => Assert.Matches("^[a-z2-9]{4}(-[a-z2-9]{4}){3}$", AppPasswordFormat.Generate());

    [Fact]
    public void StoreVerifiesAndRevokes()
    {
        var path = System.IO.Path.GetTempFileName();
        var store = DoormanStore.OpenForTests(path);
        var user = Guid.NewGuid();
        var (rec, pw) = store.CreateAppPassword(user, "TV", 0);
        Assert.NotNull(store.VerifyAppPassword(user, pw.ToUpperInvariant()));
        Assert.Null(store.VerifyAppPassword(Guid.NewGuid(), pw));
        Assert.DoesNotContain(pw, System.IO.File.ReadAllText(path));
        store.RevokeAppPassword(user, rec.Id);
        Assert.Null(store.VerifyAppPassword(user, pw));
    }

    [Fact]
    public void LoginMergeKeepsAdminText()
    {
        var once = LoginPageInjector.Merge("Welcome!", "<!-- doorman:start -->X<!-- doorman:end -->", "<!-- doorman:start -->", "<!-- doorman:end -->");
        var twice = LoginPageInjector.Merge(once, "<!-- doorman:start -->Y<!-- doorman:end -->", "<!-- doorman:start -->", "<!-- doorman:end -->");
        Assert.Equal("<!-- doorman:start -->Y<!-- doorman:end -->\n\nWelcome!", twice);
        Assert.Equal("Welcome!", LoginPageInjector.Merge(twice, string.Empty, "<!-- doorman:start -->", "<!-- doorman:end -->"));
    }

    [Fact]
    public void ButtonsAreEncoded()
    {
        var cfg = new PluginConfiguration();
        cfg.Providers.Add(new ProviderConfig { Id = "x", DisplayName = "<script>alert(1)</script>" });
        var html = LoginPageInjector.BuildButtonsHtml(cfg);
        Assert.DoesNotContain("<script>", html);
    }

    [Theory]
    [InlineData("Alice Smith", "Alice Smith")]
    [InlineData("bob/../x", "bob_.._x")]
    [InlineData("..", "user")]
    public void UsernamesSanitized(string input, string expected) => Assert.Equal(expected, UserProvisioner.SanitizeUsername(input));

    [Fact]
    public void ImportsOldSsoConfig()
    {
        const string xml = """
<?xml version="1.0"?>
<PluginConfiguration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <SamlConfigs />
  <OidConfigs>
    <item>
      <key><string>Authentik</string></key>
      <value>
        <PluginConfiguration>
          <OidEndpoint>https://auth.example.com/application/o/jellyfin/.well-known/openid-configuration</OidEndpoint>
          <OidClientId>cid</OidClientId>
          <OidSecret>sec</OidSecret>
          <Enabled>true</Enabled>
          <EnableAuthorization>true</EnableAuthorization>
          <EnableAllFolders>false</EnableAllFolders>
          <EnabledFolders><string>f1</string></EnabledFolders>
          <AdminRoles><string>admins</string></AdminRoles>
          <Roles><string>users</string></Roles>
          <EnableFolderRoles>true</EnableFolderRoles>
          <FolderRoleMapping><FolderRoleMap><Role>kids</Role><Folders><string>f2</string></Folders></FolderRoleMap></FolderRoleMapping>
          <RoleClaim>groups</RoleClaim>
          <OidScopes><string>groups</string></OidScopes>
          <CanonicalLinks><item><key><string>alice</string></key><value><guid>3f2504e0-4f89-11d3-9a0c-0305e82c3301</guid></value></item></CanonicalLinks>
        </PluginConfiguration>
      </value>
    </item>
  </OidConfigs>
</PluginConfiguration>
""";
        var r = SsoImporter.Import(xml);
        var p = Assert.Single(r.Providers);
        Assert.Equal("authentik", p.Id);
        Assert.False(p.Enabled);
        Assert.Equal("https://auth.example.com/application/o/jellyfin", p.Issuer);
        Assert.Equal(new[] { "users" }, p.AllowedGroups);
        Assert.Equal(new[] { "admins" }, p.AdminGroups);
        Assert.Equal("kids", Assert.Single(p.LibraryMappings).Group);
        Assert.Contains("groups", p.Scopes, StringComparison.Ordinal);
        Assert.Equal("alice", Assert.Single(r.Links).Subject);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData(UserProvisioner.DefaultProviderId, false)]
    [InlineData("Jellyfin.Plugin.Doorman.Auth.DoormanAuthenticationProvider", false)]
    [InlineData("Jellyfin.Plugin.LDAP_Auth.LdapAuthenticationProviderPlugin", true)]
    public void UsesOtherProvider(string? providerId, bool expected)
        => Assert.Equal(expected, UserProvisioner.UsesOtherProvider(providerId));

    [Theory]
    [InlineData("Jellyfin Web", true)]
    [InlineData("jellyfin web", true)]
    [InlineData("Jellyfin Media Player", true)]
    [InlineData("Swiftfin tvOS", false)]
    [InlineData("Infuse", false)]
    [InlineData(null, false)]
    public void HtmlClients(string? client, bool expected)
        => Assert.Equal(expected, BrandingFilter.IsHtmlClient(client));

    [Fact]
    public void NativeHint()
    {
        var cfg = new PluginConfiguration();
        Assert.Equal("On a TV: choose Quick Connect, then enter the code at watch.example.com/Doorman/Device", BrandingFilter.NativeHint(cfg, "https://watch.example.com/"));
        Assert.EndsWith("http://10.0.0.5:8096/Doorman/Device", BrandingFilter.NativeHint(cfg, "http://10.0.0.5:8096"));
        cfg.NativeAppHint = "  ";
        Assert.Equal(string.Empty, BrandingFilter.NativeHint(cfg, "https://x"));
        cfg.NativeAppHint = "Go to {URL}";
        cfg.EnableDeviceLink = false;
        Assert.Equal(string.Empty, BrandingFilter.NativeHint(cfg, "https://x"));
        cfg.EnableDeviceLink = true;
        Assert.Equal("Go to x/Doorman/Device", BrandingFilter.NativeHint(cfg, "https://x"));
    }
}
