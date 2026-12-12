using System;
using System.Collections.Generic;
using MediaBrowser.Model.Plugins;

namespace Jellyfin.Plugin.Doorman.Configuration;

/// <summary>
/// Plugin-wide settings. Stored as XML by Jellyfin.
/// </summary>
public class PluginConfiguration : BasePluginConfiguration
{
    /// <summary>
    /// Gets or sets the public URL of the server, e.g. https://jellyfin.example.com (no trailing slash).
    /// Used to build redirect URIs. Empty means derive from the request.
    /// </summary>
    public string PublicBaseUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the configured identity providers.</summary>
    public List<ProviderConfig> Providers { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether sign-in buttons are added to the web login page.</summary>
    public bool InjectLoginButtons { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether the username/password form is hidden on the web login page.</summary>
    public bool HidePasswordLogin { get; set; }

    /// <summary>Gets or sets a value indicating whether app passwords are enabled.</summary>
    public bool EnableAppPasswords { get; set; } = true;

    /// <summary>Gets or sets the number of days after which an app password expires. 0 = never.</summary>
    public int AppPasswordMaxAgeDays { get; set; }

    /// <summary>Gets or sets the maximum number of app passwords per user.</summary>
    public int MaxAppPasswordsPerUser { get; set; } = 10;

    /// <summary>Gets or sets a value indicating whether the Quick Connect bridge page is enabled.</summary>
    public bool EnableDeviceLink { get; set; } = true;

    /// <summary>
    /// Gets or sets plain text added under the login disclaimer in apps that can't show the sign-in buttons
    /// (Swiftfin, other native TV apps). <c>{url}</c> becomes the device sign-in page address. Empty turns it off.
    /// </summary>
    public string NativeAppHint { get; set; } = "On a TV: choose Quick Connect, then enter the code at {url}";

    /// <summary>
    /// Gets or sets a value indicating whether linking an SSO identity to an existing administrator account
    /// requires approval by another administrator.
    /// </summary>
    public bool RequireApprovalToLinkAdmins { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether administrators keep their local Jellyfin password after linking.
    /// When false they move to the Doorman provider like everyone else (password logins then only accept app passwords).
    /// </summary>
    public bool AdminsKeepLocalPassword { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether users on another authentication plugin (LDAP, for example) move to Doorman
    /// when they sign in with SSO. Off by default so their existing password keeps working until that plugin is removed.
    /// </summary>
    public bool TakeOverOtherProviders { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether users that lose access (allowed-groups check fails) are disabled
    /// and their app passwords revoked.
    /// </summary>
    public bool DisableUsersWhenAccessRemoved { get; set; } = true;
}

/// <summary>
/// One OpenID Connect provider.
/// </summary>
public class ProviderConfig
{
    /// <summary>Gets or sets the URL-safe identifier, e.g. "authentik". Used in callback URLs.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the label on the sign-in button.</summary>
    public string DisplayName { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    /// <summary>Gets or sets the issuer URL. "/.well-known/openid-configuration" is appended for discovery.</summary>
    public string Issuer { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>Gets or sets space-separated scopes.</summary>
    public string Scopes { get; set; } = "openid profile email groups";

    /// <summary>Gets or sets the claim used as the Jellyfin username.</summary>
    public string UsernameClaim { get; set; } = "preferred_username";

    /// <summary>Gets or sets the claim holding group or role names.</summary>
    public string GroupsClaim { get; set; } = "groups";

    /// <summary>Gets or sets a value indicating whether the userinfo endpoint is called and merged into the claims.</summary>
    public bool UseUserInfo { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether Jellyfin users are created on first sign-in.</summary>
    public bool AutoCreateUsers { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether an unlinked identity may be linked to an existing user with the same name.</summary>
    public bool LinkByUsername { get; set; } = true;

    /// <summary>Gets or sets the groups allowed to sign in. Empty = everyone the IdP lets through.</summary>
    public List<string> AllowedGroups { get; set; } = new();

    /// <summary>Gets or sets the groups whose members are Jellyfin administrators. Empty = don't manage admin rights.</summary>
    public List<string> AdminGroups { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether library access is managed from groups.</summary>
    public bool ManageLibraryAccess { get; set; }

    /// <summary>Gets or sets the groups whose members get every library.</summary>
    public List<string> AllLibrariesGroups { get; set; } = new();

    /// <summary>Gets or sets group-to-library mappings.</summary>
    public List<LibraryMapping> LibraryMappings { get; set; } = new();

    /// <summary>Gets or sets libraries every signed-in user gets, in addition to mapped ones.</summary>
    public List<string> DefaultLibraries { get; set; } = new();

    /// <summary>Gets or sets a value indicating whether the HTTP issuer check is relaxed for http:// issuers (testing only).</summary>
    public bool AllowHttpIssuer { get; set; }
}

/// <summary>
/// Maps one group to a set of libraries.
/// </summary>
public class LibraryMapping
{
    public string Group { get; set; } = string.Empty;

    /// <summary>Gets or sets library (collection folder) IDs.</summary>
    public List<string> Libraries { get; set; } = new();
}
