using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using Jellyfin.Plugin.Doorman.Oidc;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>What the user is signing in for.</summary>
public enum SignInPurpose
{
    /// <summary>Sign in to the Jellyfin web client.</summary>
    Login,

    /// <summary>Approve a Quick Connect code for another device.</summary>
    Device,

    /// <summary>Manage app passwords.</summary>
    Passwords
}

/// <summary>An authorization request in flight.</summary>
public sealed record PendingAuth(string ProviderId, string Verifier, string Nonce, SignInPurpose Purpose, string RedirectUri, string? DeviceCode, DateTime Expires);

/// <summary>A one-time ticket the web login page trades for a Jellyfin session.</summary>
public sealed record LoginTicket(Guid UserId, DateTime Expires);

/// <summary>
/// Short-lived, single-use server-side state. In memory: a restart just means signing in again.
/// </summary>
public class StateCache
{
    private readonly ConcurrentDictionary<string, PendingAuth> _auth = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, LoginTicket> _tickets = new(StringComparer.Ordinal);

    public static string NewToken() => JwtValidator.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    /// <summary>Cap on sign-ins in flight, so anonymous /Doorman/Start requests can't grow memory without bound.</summary>
    private const int MaxPending = 5000;

    public string AddAuth(PendingAuth auth)
    {
        Sweep();
        if (_auth.Count >= MaxPending)
        {
            foreach (var k in _auth.OrderBy(kv => kv.Value.Expires).Take(_auth.Count - MaxPending + 1).Select(kv => kv.Key).ToList())
            {
                _auth.TryRemove(k, out _);
            }
        }

        var state = NewToken();
        _auth[state] = auth;
        return state;
    }

    public PendingAuth? TakeAuth(string state)
        => _auth.TryRemove(state, out var a) && a.Expires > DateTime.UtcNow ? a : null;

    public string AddTicket(Guid userId)
    {
        Sweep();
        if (_tickets.Count >= MaxPending)
        {
            foreach (var k in _tickets.OrderBy(kv => kv.Value.Expires).Take(_tickets.Count - MaxPending + 1).Select(kv => kv.Key).ToList())
            {
                _tickets.TryRemove(k, out _);
            }
        }

        var t = NewToken();
        _tickets[t] = new LoginTicket(userId, DateTime.UtcNow.AddMinutes(2));
        return t;
    }

    public LoginTicket? TakeTicket(string ticket)
        => _tickets.TryRemove(ticket, out var t) && t.Expires > DateTime.UtcNow ? t : null;

    private void Sweep()
    {
        var now = DateTime.UtcNow;
        foreach (var k in _auth.Where(kv => kv.Value.Expires < now).Select(kv => kv.Key).ToList())
        {
            _auth.TryRemove(k, out _);
        }

        foreach (var k in _tickets.Where(kv => kv.Value.Expires < now).Select(kv => kv.Key).ToList())
        {
            _tickets.TryRemove(k, out _);
        }
    }
}
