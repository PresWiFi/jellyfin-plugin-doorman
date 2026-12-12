using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Plugin.Doorman.Store;
using MediaBrowser.Controller.Authentication;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Auth;

/// <summary>
/// Jellyfin authentication provider for users linked to an identity provider.
/// The username/password box accepts only that user's app passwords, which is how TV apps without SSO sign in.
/// </summary>
/// <remarks>
/// Registered in <see cref="ServiceRegistrator"/>. IUserManager depends on every IAuthenticationProvider,
/// so this class must not take IUserManager (or anything that needs it) in its constructor; it reaches
/// shared state through <see cref="DoormanStore.Instance"/>.
/// </remarks>
public class DoormanAuthenticationProvider : IAuthenticationProvider, IRequiresResolvedUser
{
    /// <summary>The provider ID Jellyfin stores on users: the type's full name.</summary>
    public static readonly string ProviderId = typeof(DoormanAuthenticationProvider).FullName!;

    private static readonly ConcurrentDictionary<Guid, FailureWindow> Failures = new();
    private const int MaxFailures = 10;
    private static readonly TimeSpan FailureWindowLength = TimeSpan.FromMinutes(15);

    private readonly ILogger<DoormanAuthenticationProvider> _logger;

    public DoormanAuthenticationProvider(ILogger<DoormanAuthenticationProvider> logger)
    {
        _logger = logger;
    }

    public string Name => "Doorman (SSO + app passwords)";

    public bool IsEnabled => true;

    public Task<ProviderAuthenticationResult> Authenticate(string username, string password)
        => Authenticate(username, password, null);

    public Task<ProviderAuthenticationResult> Authenticate(string username, string password, User? resolvedUser)
    {
        if (resolvedUser is null)
        {
            // Doorman never creates users from a password login.
            throw new AuthenticationException("Unknown user.");
        }

        var config = Plugin.Instance?.Configuration;
        if (config is null || !config.EnableAppPasswords)
        {
            throw new AuthenticationException("App passwords are disabled. Sign in with SSO.");
        }

        var now = DateTime.UtcNow;
        var window = Failures.GetOrAdd(resolvedUser.Id, _ => new FailureWindow());
        lock (window)
        {
            if (now - window.Start > FailureWindowLength)
            {
                window.Start = now;
                window.Count = 0;
            }

            if (window.Count >= MaxFailures)
            {
                _logger.LogWarning("Doorman: app password sign-in for {User} blocked after {Count} failures", resolvedUser.Username, window.Count);
                throw new AuthenticationException("Too many failed attempts. Try again later.");
            }
        }

        var match = string.IsNullOrEmpty(password) ? null : DoormanStore.Instance.VerifyAppPassword(resolvedUser.Id, password);
        if (match is null)
        {
            lock (window)
            {
                window.Count++;
            }

            throw new AuthenticationException("Invalid username or password.");
        }

        lock (window)
        {
            window.Count = 0;
        }

        _logger.LogInformation("Doorman: {User} signed in with app password '{Label}'", resolvedUser.Username, match.Label);
        return Task.FromResult(new ProviderAuthenticationResult { Username = resolvedUser.Username });
    }

    public Task ChangePassword(User user, string newPassword)
    {
        // Linked users have no Jellyfin password. Ignore rather than fail so the admin UI doesn't error.
        _logger.LogInformation("Doorman: ignored password change for SSO user {User}; use app passwords instead", user.Username);
        return Task.CompletedTask;
    }

    private sealed class FailureWindow
    {
        public DateTime Start { get; set; } = DateTime.UtcNow;

        public int Count { get; set; }
    }
}
