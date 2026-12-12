using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.Doorman.Configuration;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Oidc;

/// <summary>
/// Authorization code flow with PKCE against any OpenID Provider that publishes discovery metadata.
/// </summary>
public class OidcClient
{
    private static readonly TimeSpan MetadataLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan JwksMinRefresh = TimeSpan.FromMinutes(1);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<OidcClient> _logger;
    private readonly ConcurrentDictionary<string, CachedMetadata> _cache = new(StringComparer.Ordinal);

    public OidcClient(IHttpClientFactory httpClientFactory, ILogger<OidcClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        if (Plugin.Instance is { } plugin)
        {
            plugin.ConfigurationChanged += (_, _) => ClearCache();
        }
    }

    public static string CreatePkceVerifier() => JwtValidator.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    public static string PkceChallenge(string verifier)
        => JwtValidator.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    public async Task<OidcDiscovery> GetDiscoveryAsync(ProviderConfig provider, CancellationToken ct)
        => (await GetMetadataAsync(provider, false, ct).ConfigureAwait(false)).Discovery;

    public async Task<string> BuildAuthorizeUrlAsync(ProviderConfig provider, string redirectUri, string state, string nonce, string verifier, CancellationToken ct)
    {
        var d = await GetDiscoveryAsync(provider, ct).ConfigureAwait(false);
        var q = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = provider.ClientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = NormalizeScopes(provider.Scopes),
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = PkceChallenge(verifier),
            ["code_challenge_method"] = "S256",
        };
        var sep = d.AuthorizationEndpoint.Contains('?', StringComparison.Ordinal) ? "&" : "?";
        return d.AuthorizationEndpoint + sep + string.Join("&", q.Select(kv => Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value)));
    }

    /// <summary>
    /// Exchanges the code, validates the ID token and returns the merged claims.
    /// </summary>
    public async Task<Dictionary<string, JsonElement>> RedeemCodeAsync(
        ProviderConfig provider,
        string code,
        string redirectUri,
        string verifier,
        string nonce,
        CancellationToken ct)
    {
        var meta = await GetMetadataAsync(provider, false, ct).ConfigureAwait(false);
        var d = meta.Discovery;

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        };

        using var req = new HttpRequestMessage(HttpMethod.Post, d.TokenEndpoint);
        var methods = d.TokenEndpointAuthMethods ?? new[] { "client_secret_basic" };
        if (string.IsNullOrEmpty(provider.ClientSecret))
        {
            form["client_id"] = provider.ClientId;
        }
        else if (methods.Contains("client_secret_basic") || !methods.Contains("client_secret_post"))
        {
            var basic = Uri.EscapeDataString(provider.ClientId) + ":" + Uri.EscapeDataString(provider.ClientSecret);
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(basic)));
        }
        else
        {
            form["client_id"] = provider.ClientId;
            form["client_secret"] = provider.ClientSecret;
        }

        req.Content = new FormUrlEncodedContent(form);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        var http = _httpClientFactory.CreateClient("Doorman");
        using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            throw new OidcException("Token endpoint returned " + (int)resp.StatusCode + ": " + Truncate(body));
        }

        using var tokenDoc = JsonDocument.Parse(body);
        var root = tokenDoc.RootElement;
        if (!root.TryGetProperty("id_token", out var idTokenEl) || idTokenEl.GetString() is not { } idToken)
        {
            throw new OidcException("Token response has no id_token. Is the 'openid' scope requested?");
        }

        JsonElement payload;
        try
        {
            payload = JwtValidator.Validate(idToken, meta.Jwks, provider.ClientSecret, d.Issuer, provider.ClientId, nonce, DateTimeOffset.UtcNow);
        }
        catch (OidcException) when (DateTimeOffset.UtcNow - meta.JwksFetched > JwksMinRefresh)
        {
            // Keys may have rotated. Refresh once and retry.
            meta = await GetMetadataAsync(provider, true, ct).ConfigureAwait(false);
            payload = JwtValidator.Validate(idToken, meta.Jwks, provider.ClientSecret, d.Issuer, provider.ClientId, nonce, DateTimeOffset.UtcNow);
        }

        var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in payload.EnumerateObject())
        {
            claims[p.Name] = p.Value.Clone();
        }

        if (provider.UseUserInfo && !string.IsNullOrEmpty(d.UserInfoEndpoint)
            && root.TryGetProperty("access_token", out var at) && at.GetString() is { } accessToken)
        {
            try
            {
                using var uiReq = new HttpRequestMessage(HttpMethod.Get, d.UserInfoEndpoint);
                uiReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                uiReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                using var uiResp = await http.SendAsync(uiReq, ct).ConfigureAwait(false);
                if (uiResp.IsSuccessStatusCode
                    && uiResp.Content.Headers.ContentType?.MediaType == "application/json")
                {
                    using var ui = JsonDocument.Parse(await uiResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
                    var sub = ui.RootElement.TryGetProperty("sub", out var s) ? s.GetString() : null;
                    if (sub == claims["sub"].GetString())
                    {
                        foreach (var p in ui.RootElement.EnumerateObject())
                        {
                            if (!claims.ContainsKey(p.Name))
                            {
                                claims[p.Name] = p.Value.Clone();
                            }
                        }
                    }
                    else
                    {
                        _logger.LogWarning("Doorman: userinfo sub does not match ID token sub for provider {Provider}; ignoring userinfo", provider.Id);
                    }
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException)
            {
                _logger.LogWarning(ex, "Doorman: userinfo request failed for provider {Provider}", provider.Id);
            }
        }

        return claims;
    }

    /// <summary>Drops cached metadata, e.g. after the configuration changes.</summary>
    public void ClearCache() => _cache.Clear();

    private static string NormalizeScopes(string scopes)
    {
        var list = (scopes ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (!list.Contains("openid"))
        {
            list.Insert(0, "openid");
        }

        return string.Join(' ', list.Distinct());
    }

    private static string Truncate(string s) => s.Length > 300 ? s[..300] + "..." : s;

    private async Task<CachedMetadata> GetMetadataAsync(ProviderConfig provider, bool forceJwks, CancellationToken ct)
    {
        var key = provider.Id + "|" + provider.Issuer;
        if (!forceJwks && _cache.TryGetValue(key, out var cached) && DateTimeOffset.UtcNow - cached.Fetched < MetadataLifetime)
        {
            return cached;
        }

        var issuer = provider.Issuer.TrimEnd('/');
        if (!issuer.StartsWith("https://", StringComparison.OrdinalIgnoreCase) && !provider.AllowHttpIssuer)
        {
            throw new OidcException("Issuer must use https:// (provider '" + provider.Id + "').");
        }

        var http = _httpClientFactory.CreateClient("Doorman");
        var discoveryUrl = issuer.Contains("/.well-known/", StringComparison.Ordinal) ? issuer : issuer + "/.well-known/openid-configuration";
        var discovery = JsonSerializer.Deserialize<OidcDiscovery>(await http.GetStringAsync(discoveryUrl, ct).ConfigureAwait(false))
            ?? throw new OidcException("Empty discovery document at " + discoveryUrl);

        if (string.IsNullOrEmpty(discovery.AuthorizationEndpoint) || string.IsNullOrEmpty(discovery.TokenEndpoint) || string.IsNullOrEmpty(discovery.JwksUri))
        {
            throw new OidcException("Discovery document at " + discoveryUrl + " is missing endpoints.");
        }

        // When the admin pasted the full discovery URL there is no issuer to compare against;
        // the ID token is still checked against the issuer the document declares.
        var configuredIsDiscoveryUrl = issuer.Contains("/.well-known/", StringComparison.Ordinal);
        if (!configuredIsDiscoveryUrl && !string.Equals(discovery.Issuer.TrimEnd('/'), issuer, StringComparison.Ordinal))
        {
            throw new OidcException("Discovery issuer '" + discovery.Issuer + "' does not match configured issuer '" + issuer + "'.");
        }

        using var jwksDoc = JsonDocument.Parse(await http.GetStringAsync(discovery.JwksUri, ct).ConfigureAwait(false));
        var meta = new CachedMetadata(discovery, jwksDoc.RootElement.Clone(), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        _cache[key] = meta;
        return meta;
    }

    private sealed record CachedMetadata(OidcDiscovery Discovery, JsonElement Jwks, DateTimeOffset Fetched, DateTimeOffset JwksFetched);
}
