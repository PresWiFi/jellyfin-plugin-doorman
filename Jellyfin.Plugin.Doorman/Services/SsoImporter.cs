using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using Jellyfin.Plugin.Doorman.Configuration;
using Jellyfin.Plugin.Doorman.Store;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Converts the archived jellyfin-plugin-sso (SSO-Auth.xml) OpenID settings into Doorman providers and links.
/// SAML providers are reported but not imported.
/// </summary>
public static class SsoImporter
{
    public sealed record ImportResult(List<ProviderConfig> Providers, List<IdentityLink> Links, List<string> Notes);

    public static ImportResult Import(string xml)
    {
        var doc = XDocument.Parse(xml);
        var providers = new List<ProviderConfig>();
        var links = new List<IdentityLink>();
        var notes = new List<string>();

        var saml = doc.Root?.Element("SamlConfigs")?.Elements("item").Count() ?? 0;
        if (saml > 0)
        {
            notes.Add(saml + " SAML provider(s) skipped: Doorman supports OpenID Connect only.");
        }

        foreach (var item in doc.Root?.Element("OidConfigs")?.Elements("item") ?? Enumerable.Empty<XElement>())
        {
            var name = item.Element("key")?.Element("string")?.Value?.Trim();
            var c = item.Element("value")?.Elements().FirstOrDefault();
            if (string.IsNullOrEmpty(name) || c is null)
            {
                continue;
            }

            string S(string n) => c.Element(n)?.Value?.Trim() ?? string.Empty;
            bool B(string n) => string.Equals(S(n), "true", StringComparison.OrdinalIgnoreCase);
            List<string> L(string n) => c.Element(n)?.Elements().Select(e => e.Value.Trim()).Where(v => v.Length > 0).ToList() ?? new List<string>();

            var p = new ProviderConfig
            {
                Id = MakeId(name),
                DisplayName = name,
                Enabled = false, // review before turning on
                Issuer = S("OidEndpoint").Replace("/.well-known/openid-configuration", string.Empty, StringComparison.Ordinal).TrimEnd('/'),
                ClientId = S("OidClientId"),
                ClientSecret = S("OidSecret"),
                Scopes = string.Join(' ', new[] { "openid", "profile" }.Concat(L("OidScopes")).Distinct()),
                UsernameClaim = string.IsNullOrEmpty(S("DefaultUsernameClaim")) ? "preferred_username" : S("DefaultUsernameClaim"),
                GroupsClaim = string.IsNullOrEmpty(S("RoleClaim")) ? "groups" : S("RoleClaim"),
                UseUserInfo = !B("DoNotLoadProfile"),
                AllowedGroups = B("EnableAuthorization") ? L("Roles") : new List<string>(),
                AdminGroups = B("EnableAuthorization") ? L("AdminRoles") : new List<string>(),
                ManageLibraryAccess = B("EnableAuthorization"),
                DefaultLibraries = L("EnabledFolders"),
                AllowHttpIssuer = B("DisableHttps"),
            };
            if (B("EnableAllFolders"))
            {
                // Everyone allowed in got all libraries.
                p.AllLibrariesGroups = p.AllowedGroups.Count > 0 ? new List<string>(p.AllowedGroups) : new List<string>();
                if (p.AllowedGroups.Count == 0)
                {
                    p.ManageLibraryAccess = false;
                }
            }

            if (B("EnableFolderRoles"))
            {
                foreach (var m in c.Element("FolderRoleMapping")?.Elements() ?? Enumerable.Empty<XElement>())
                {
                    p.LibraryMappings.Add(new LibraryMapping
                    {
                        Group = m.Element("Role")?.Value?.Trim() ?? string.Empty,
                        Libraries = m.Element("Folders")?.Elements().Select(e => e.Value.Trim()).ToList() ?? new List<string>(),
                    });
                }
            }

            if (B("EnableLiveTvRoles") || B("EnableLiveTv"))
            {
                notes.Add(name + ": Live TV role settings are not imported.");
            }

            providers.Add(p);

            // CanonicalLinks: username claim value -> Jellyfin user ID. The old plugin keyed links by username, not 'sub',
            // so these are stored with Subject = "name:<value>" and only used if the IdP sends the same value as sub.
            foreach (var link in c.Element("CanonicalLinks")?.Elements("item") ?? Enumerable.Empty<XElement>())
            {
                var key = link.Element("key")?.Element("string")?.Value;
                var val = link.Element("value")?.Element("guid")?.Value;
                if (!string.IsNullOrEmpty(key) && Guid.TryParse(val, out var uid))
                {
                    links.Add(new IdentityLink { ProviderId = p.Id, Subject = key, UserId = uid, LastUsername = key, Created = DateTime.UtcNow });
                }
            }
        }

        if (links.Count > 0)
        {
            notes.Add("The old plugin linked accounts by username claim, Doorman by the 'sub' claim. Imported links only match if your IdP's 'sub' equals the old username value; otherwise users are matched by username on first sign-in.");
        }

        return new ImportResult(providers, links, notes);
    }

    private static string MakeId(string name)
    {
        var id = new string(name.ToLowerInvariant().Select(ch => char.IsAsciiLetterOrDigit(ch) ? ch : '-').ToArray()).Trim('-');
        return id.Length == 0 ? "provider" : id;
    }
}
