using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.Doorman.Auth;
using Jellyfin.Plugin.Doorman.Configuration;
using Jellyfin.Plugin.Doorman.Store;
using MediaBrowser.Controller.Library;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>Outcome of resolving an SSO sign-in to a Jellyfin user.</summary>
public enum ProvisionStatus
{
    Ready,
    PendingApproval,
    Denied
}

/// <summary>Result of <see cref="UserProvisioner.ResolveAsync"/>.</summary>
public sealed record ProvisionResult(ProvisionStatus Status, User? User, string Message)
{
    public static ProvisionResult Denied(string message) => new(ProvisionStatus.Denied, null, message);
}

/// <summary>
/// Maps an IdP identity to a Jellyfin user: find the link, or link by username, or create the user;
/// then apply group-based permissions. Runs on every SSO sign-in.
/// </summary>
public class UserProvisioner
{
    /// <summary>Jellyfin's built-in username/password provider.</summary>
    public const string DefaultProviderId = "Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider";

    private readonly IUserManager _userManager;
    private readonly ILogger<UserProvisioner> _logger;

    public UserProvisioner(IUserManager userManager, ILogger<UserProvisioner> logger)
    {
        _userManager = userManager;
        _logger = logger;
    }

    private static DoormanStore Store => DoormanStore.Instance;

    private static PluginConfiguration Config => Plugin.Instance!.Configuration;

    public async Task<ProvisionResult> ResolveAsync(ProviderConfig provider, IReadOnlyDictionary<string, JsonElement> claims)
    {
        var subject = Claims.GetString(claims, "sub")!;
        var rawName = Claims.GetString(claims, provider.UsernameClaim)
            ?? Claims.GetString(claims, "preferred_username")
            ?? Claims.GetString(claims, "email")?.Split('@')[0]
            ?? subject;
        var username = SanitizeUsername(rawName);
        var email = Claims.GetString(claims, "email");
        var groups = Claims.GetList(claims, provider.GroupsClaim);

        var link = Store.FindLink(provider.Id, subject);
        User? user = link is null ? null : _userManager.GetUserById(link.UserId);
        if (link is not null && user is null)
        {
            _logger.LogInformation("Doorman: link {Provider}/{Subject} pointed at a deleted user; removing it", provider.Id, subject);
            Store.RemoveLink(provider.Id, subject);
            link = null;
        }

        // Allowed groups
        if (provider.AllowedGroups.Count > 0 && !provider.AllowedGroups.Any(groups.Contains))
        {
            if (user is not null && Config.DisableUsersWhenAccessRemoved)
            {
                await DisableAsync(user, link!).ConfigureAwait(false);
            }

            _logger.LogInformation("Doorman: {Name} ({Provider}) is not in an allowed group", username, provider.Id);
            return ProvisionResult.Denied("Your account is not allowed to use this server.");
        }

        var created = false;
        if (user is null)
        {
            var existing = provider.LinkByUsername ? _userManager.GetUserByName(username) : null;
            if (existing is not null)
            {
                if (Store.GetLinks(existing.Id).Count > 0)
                {
                    // Another identity already owns this account. Don't let a second identity claim it by name.
                    _logger.LogWarning("Doorman: {Provider}/{Subject} tried to link by name to {User}, which already has a link", provider.Id, subject, existing.Username);
                    return ProvisionResult.Denied("A Jellyfin account named '" + existing.Username + "' is already linked to another sign-in. Ask an administrator.");
                }

                var existingPolicy = _userManager.GetUserDto(existing).Policy;
                if (existingPolicy.IsAdministrator && Config.RequireApprovalToLinkAdmins)
                {
                    Store.AddPending(new PendingLink
                    {
                        ProviderId = provider.Id,
                        Subject = subject,
                        UserId = existing.Id,
                        Username = existing.Username,
                        Email = email,
                    });
                    _logger.LogWarning("Doorman: link from {Provider}/{Subject} to admin account {User} is waiting for approval", provider.Id, subject, existing.Username);
                    return new ProvisionResult(ProvisionStatus.PendingApproval, null, "'" + existing.Username + "' is an administrator account. Another administrator must approve this link in Dashboard > Doorman.");
                }

                user = existing;
            }
            else if (provider.AutoCreateUsers)
            {
                user = await _userManager.CreateUserAsync(UniqueUsername(username)).ConfigureAwait(false);
                created = true;
                _logger.LogInformation("Doorman: created user {User} for {Provider}/{Subject}", user.Username, provider.Id, subject);
            }
            else
            {
                return ProvisionResult.Denied("There is no Jellyfin account for '" + username + "'. Ask an administrator to create one.");
            }

            link = new IdentityLink
            {
                ProviderId = provider.Id,
                Subject = subject,
                UserId = user.Id,
                LastUsername = rawName,
                Created = DateTime.UtcNow,
            };
            Store.AddOrUpdateLink(link);
        }

        await ApplyPolicyAsync(provider, user, link!, groups, created).ConfigureAwait(false);
        Store.TouchLink(provider.Id, subject, rawName);

        user = _userManager.GetUserById(user.Id)!;
        if (_userManager.GetUserDto(user).Policy.IsDisabled)
        {
            return ProvisionResult.Denied("Your Jellyfin account is disabled.");
        }

        return new ProvisionResult(ProvisionStatus.Ready, user, string.Empty);
    }

    /// <summary>Links an approved pending request.</summary>
    public void ApprovePending(PendingLink pending)
    {
        Store.AddOrUpdateLink(new IdentityLink
        {
            ProviderId = pending.ProviderId,
            Subject = pending.Subject,
            UserId = pending.UserId,
            LastUsername = pending.Username,
            Created = DateTime.UtcNow,
        });
    }

    public static string SanitizeUsername(string name)
    {
        var sb = new StringBuilder();
        foreach (var c in name.Trim())
        {
            sb.Append(char.IsLetterOrDigit(c) || c == '_' || c == ' ' || c == '-' || c == '\'' || c == '.' || c == '@' || c == '+' ? c : '_');
        }

        var s = sb.ToString().Trim();
        if (s.Length == 0 || s == "." || s == "..")
        {
            s = "user";
        }

        return s.Length > 64 ? s[..64] : s;
    }

    private string UniqueUsername(string name)
    {
        var candidate = name;
        for (var i = 2; _userManager.GetUserByName(candidate) is not null; i++)
        {
            candidate = name + "-" + i;
        }

        return candidate;
    }

    private async Task ApplyPolicyAsync(ProviderConfig provider, User user, IdentityLink link, HashSet<string> groups, bool created)
    {
        var policy = _userManager.GetUserDto(user).Policy;
        var changed = false;

        if (provider.AdminGroups.Count > 0)
        {
            var shouldBeAdmin = provider.AdminGroups.Any(groups.Contains);
            if (policy.IsAdministrator && !shouldBeAdmin && CountAdmins() <= 1)
            {
                _logger.LogWarning("Doorman: not removing admin from {User}: it is the only administrator", user.Username);
            }
            else if (policy.IsAdministrator != shouldBeAdmin)
            {
                policy.IsAdministrator = shouldBeAdmin;
                changed = true;
            }
        }

        if (provider.ManageLibraryAccess)
        {
            var all = policy.IsAdministrator || provider.AllLibrariesGroups.Any(groups.Contains);
            var folders = provider.DefaultLibraries
                .Concat(provider.LibraryMappings.Where(m => groups.Contains(m.Group)).SelectMany(m => m.Libraries))
                .Select(id => Guid.TryParse(id, out var g) ? g : Guid.Empty)
                .Where(g => g != Guid.Empty)
                .Distinct()
                .OrderBy(g => g)
                .ToArray();
            if (policy.EnableAllFolders != all || !policy.EnabledFolders.OrderBy(g => g).SequenceEqual(folders))
            {
                policy.EnableAllFolders = all;
                policy.EnabledFolders = all ? Array.Empty<Guid>() : folders;
                changed = true;
            }
        }

        var keepLocal = (policy.IsAdministrator && Config.AdminsKeepLocalPassword)
            || (!Config.TakeOverOtherProviders && UsesOtherProvider(policy.AuthenticationProviderId));
        if (!keepLocal && !string.Equals(policy.AuthenticationProviderId, DoormanAuthenticationProvider.ProviderId, StringComparison.Ordinal))
        {
            policy.AuthenticationProviderId = DoormanAuthenticationProvider.ProviderId;
            changed = true;
        }

        if (link.DisabledByDoorman && policy.IsDisabled)
        {
            policy.IsDisabled = false;
            link.DisabledByDoorman = false;
            Store.AddOrUpdateLink(link);
            changed = true;
        }

        if (changed || created)
        {
            await _userManager.UpdatePolicyAsync(user.Id, policy).ConfigureAwait(false);
        }
    }

    private async Task DisableAsync(User user, IdentityLink link)
    {
        var policy = _userManager.GetUserDto(user).Policy;
        if (policy.IsAdministrator)
        {
            _logger.LogWarning("Doorman: {User} lost access but is an administrator; not disabling", user.Username);
            return;
        }

        var revoked = Store.RevokeAllAppPasswords(user.Id);
        if (!policy.IsDisabled)
        {
            policy.IsDisabled = true;
            await _userManager.UpdatePolicyAsync(user.Id, policy).ConfigureAwait(false);
            link.DisabledByDoorman = true;
            Store.AddOrUpdateLink(link);
        }

        _logger.LogInformation("Doorman: disabled {User} and revoked {Count} app passwords (no longer in an allowed group)", user.Username, revoked);
    }

    private int CountAdmins() => _userManager.GetUsers().Count(u => _userManager.GetUserDto(u).Policy.IsAdministrator);

    /// <summary>
    /// True when the user signs in through a provider other than Jellyfin's built-in one or Doorman (LDAP, for example).
    /// </summary>
    /// <param name="providerId">The user's authentication provider ID.</param>
    /// <returns>Whether the provider is a third one.</returns>
    public static bool UsesOtherProvider(string? providerId)
        => !string.IsNullOrEmpty(providerId)
            && !string.Equals(providerId, DefaultProviderId, StringComparison.Ordinal)
            && !string.Equals(providerId, DoormanAuthenticationProvider.ProviderId, StringComparison.Ordinal);
}
