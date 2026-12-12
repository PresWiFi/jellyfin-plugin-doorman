using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Jellyfin.Plugin.Doorman.Store;

/// <summary>
/// Identity links, app passwords and pending admin approvals, kept in one JSON file in the plugin's data folder.
/// Small data, rare writes: a lock and an atomic file replace are enough.
/// </summary>
public sealed class DoormanStore
{
    private static readonly object InstanceLock = new();
    private static DoormanStore? _instance;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly object _lock = new();
    private readonly string _path;
    private StoreData _data;

    private DoormanStore(string path)
    {
        _path = path;
        _data = Load(path);
        if (string.IsNullOrEmpty(_data.SigningKey))
        {
            _data.SigningKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            Save();
        }
    }

    /// <summary>
    /// Gets the shared store. The authentication provider is created by Jellyfin outside the plugin's DI container,
    /// so everything reaches the store through this.
    /// </summary>
    public static DoormanStore Instance
    {
        get
        {
            if (_instance is not null)
            {
                return _instance;
            }

            lock (InstanceLock)
            {
                if (_instance is null)
                {
                    var plugin = Plugin.Instance ?? throw new InvalidOperationException("Doorman plugin is not loaded.");
                    Directory.CreateDirectory(plugin.DataFolderPath);
                    _instance = new DoormanStore(Path.Combine(plugin.DataFolderPath, "doorman.json"));
                }

                return _instance;
            }
        }
    }

    /// <summary>Creates a store at an explicit path (tests).</summary>
    public static DoormanStore OpenForTests(string path) => new(path);

    public byte[] SigningKey => Convert.FromBase64String(_data.SigningKey);

    // ---------- identity links ----------

    public IdentityLink? FindLink(string providerId, string subject)
    {
        lock (_lock)
        {
            return _data.Links.FirstOrDefault(l => l.ProviderId == providerId && l.Subject == subject)?.Copy();
        }
    }

    public List<IdentityLink> GetLinks(Guid? userId = null)
    {
        lock (_lock)
        {
            return _data.Links.Where(l => userId is null || l.UserId == userId).Select(l => l.Copy()).ToList();
        }
    }

    public void AddOrUpdateLink(IdentityLink link)
    {
        lock (_lock)
        {
            _data.Links.RemoveAll(l => l.ProviderId == link.ProviderId && l.Subject == link.Subject);
            _data.Links.Add(link.Copy());
            Save();
        }
    }

    public void TouchLink(string providerId, string subject, string? lastUsername)
    {
        lock (_lock)
        {
            var l = _data.Links.FirstOrDefault(x => x.ProviderId == providerId && x.Subject == subject);
            if (l is not null)
            {
                l.LastLogin = DateTime.UtcNow;
                l.LastUsername = lastUsername ?? l.LastUsername;
                Save();
            }
        }
    }

    public bool RemoveLink(string providerId, string subject)
    {
        lock (_lock)
        {
            var n = _data.Links.RemoveAll(l => l.ProviderId == providerId && l.Subject == subject);
            if (n > 0)
            {
                Save();
            }

            return n > 0;
        }
    }

    public void RemoveUser(Guid userId)
    {
        lock (_lock)
        {
            _data.Links.RemoveAll(l => l.UserId == userId);
            _data.AppPasswords.RemoveAll(p => p.UserId == userId);
            _data.Pending.RemoveAll(p => p.UserId == userId);
            Save();
        }
    }

    // ---------- pending admin approvals ----------

    public PendingLink AddPending(PendingLink pending)
    {
        lock (_lock)
        {
            _data.Pending.RemoveAll(p => p.ProviderId == pending.ProviderId && p.Subject == pending.Subject);
            _data.Pending.Add(pending);
            Save();
            return pending;
        }
    }

    public List<PendingLink> GetPending()
    {
        lock (_lock)
        {
            return _data.Pending.Select(p => p with { }).ToList();
        }
    }

    public PendingLink? TakePending(Guid id)
    {
        lock (_lock)
        {
            var p = _data.Pending.FirstOrDefault(x => x.Id == id);
            if (p is not null)
            {
                _data.Pending.Remove(p);
                Save();
            }

            return p;
        }
    }

    // ---------- app passwords ----------

    /// <summary>
    /// Creates an app password and returns (record, plaintext). The plaintext is never stored.
    /// </summary>
    public (AppPassword Record, string Plaintext) CreateAppPassword(Guid userId, string label, int maxAgeDays)
    {
        var plaintext = AppPasswordFormat.Generate();
        var record = new AppPassword
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Label = string.IsNullOrWhiteSpace(label) ? "Device" : label.Trim()[..Math.Min(label.Trim().Length, 60)],
            Hash = AppPasswordFormat.Hash(plaintext),
            Hint = plaintext[^4..],
            Created = DateTime.UtcNow,
            Expires = maxAgeDays > 0 ? DateTime.UtcNow.AddDays(maxAgeDays) : null,
        };
        lock (_lock)
        {
            _data.AppPasswords.Add(record);
            Save();
        }

        return (record.Copy(), plaintext);
    }

    public List<AppPassword> GetAppPasswords(Guid userId)
    {
        lock (_lock)
        {
            return _data.AppPasswords.Where(p => p.UserId == userId).Select(p => p.Copy()).ToList();
        }
    }

    public bool RevokeAppPassword(Guid userId, Guid id)
    {
        lock (_lock)
        {
            var n = _data.AppPasswords.RemoveAll(p => p.UserId == userId && p.Id == id);
            if (n > 0)
            {
                Save();
            }

            return n > 0;
        }
    }

    public int RevokeAllAppPasswords(Guid userId)
    {
        lock (_lock)
        {
            var n = _data.AppPasswords.RemoveAll(p => p.UserId == userId);
            if (n > 0)
            {
                Save();
            }

            return n;
        }
    }

    /// <summary>
    /// Checks a password against the user's app passwords. On success records the use and returns the record.
    /// </summary>
    public AppPassword? VerifyAppPassword(Guid userId, string password)
    {
        var candidate = AppPasswordFormat.Hash(AppPasswordFormat.Normalize(password));
        lock (_lock)
        {
            AppPassword? match = null;
            foreach (var p in _data.AppPasswords.Where(p => p.UserId == userId))
            {
                // Compare every entry in constant time; don't stop early.
                if (CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(p.Hash), Convert.FromBase64String(candidate)))
                {
                    match = p;
                }
            }

            if (match is null || (match.Expires is { } exp && exp < DateTime.UtcNow))
            {
                return null;
            }

            match.LastUsed = DateTime.UtcNow;
            Save();
            return match.Copy();
        }
    }

    private static StoreData Load(string path)
    {
        if (!File.Exists(path))
        {
            return new StoreData();
        }

        var text = File.ReadAllText(path);
        if (string.IsNullOrWhiteSpace(text))
        {
            return new StoreData();
        }

        try
        {
            return JsonSerializer.Deserialize<StoreData>(text) ?? new StoreData();
        }
        catch (JsonException)
        {
            // Keep the broken file for inspection and start empty: users re-link by username on their next
            // sign-in and make new app passwords. Better than the plugin failing to load.
            File.Copy(path, path + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture), true);
            return new StoreData();
        }
    }

    private void Save()
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_data, JsonOptions), Encoding.UTF8);
        File.Move(tmp, _path, true);
    }

    private sealed class StoreData
    {
        public int Version { get; set; } = 1;

        public string SigningKey { get; set; } = string.Empty;

        public List<IdentityLink> Links { get; set; } = new();

        public List<AppPassword> AppPasswords { get; set; } = new();

        public List<PendingLink> Pending { get; set; } = new();
    }
}

/// <summary>An IdP identity tied to a Jellyfin user.</summary>
public class IdentityLink
{
    public string ProviderId { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public Guid UserId { get; set; }

    public string? LastUsername { get; set; }

    public DateTime Created { get; set; }

    public DateTime? LastLogin { get; set; }

    /// <summary>Gets or sets a value indicating whether Doorman disabled the user after access was removed (so it may re-enable them).</summary>
    public bool DisabledByDoorman { get; set; }

    public IdentityLink Copy() => (IdentityLink)MemberwiseClone();
}

/// <summary>A per-device password for clients without SSO.</summary>
public class AppPassword
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    public string Label { get; set; } = string.Empty;

    /// <summary>Gets or sets the base64 SHA-256 of the normalized password. The password is ~79 random bits, so a fast hash is fine.</summary>
    public string Hash { get; set; } = string.Empty;

    /// <summary>Gets or sets the last four characters, to tell passwords apart in the list.</summary>
    public string Hint { get; set; } = string.Empty;

    public DateTime Created { get; set; }

    public DateTime? LastUsed { get; set; }

    public DateTime? Expires { get; set; }

    public AppPassword Copy() => (AppPassword)MemberwiseClone();
}

/// <summary>A link to an administrator account waiting for another admin's approval.</summary>
public record PendingLink
{
    public Guid Id { get; init; } = Guid.NewGuid();

    public string ProviderId { get; init; } = string.Empty;

    public string Subject { get; init; } = string.Empty;

    public Guid UserId { get; init; }

    public string Username { get; init; } = string.Empty;

    public string? Email { get; init; }

    public DateTime Requested { get; init; } = DateTime.UtcNow;
}

/// <summary>
/// App password format: four groups of four characters from a 31-character alphabet without look-alikes
/// (no 0/o, 1/l/i), e.g. "k7wq-3fxm-pa9t-hc2e". About 79 bits. Easy to type with a TV remote.
/// </summary>
public static class AppPasswordFormat
{
    private const string Alphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    public static string Generate()
    {
        // 31 symbols * 16 positions ~= 79 bits.
        var chars = new char[16];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }

        var s = new string(chars);
        return s[..4] + "-" + s[4..8] + "-" + s[8..12] + "-" + s[12..];
    }

    /// <summary>Lower-cases and adds dashes back, so "K7WQ3FXMPA9THC2E" and "k7wq 3fxm pa9t hc2e" both work.</summary>
    public static string Normalize(string input)
    {
        var sb = new StringBuilder();
        foreach (var c in input.ToLowerInvariant())
        {
            if (char.IsLetterOrDigit(c))
            {
                sb.Append(c);
            }
        }

        var s = sb.ToString();
        return s.Length == 16 ? s[..4] + "-" + s[4..8] + "-" + s[8..12] + "-" + s[12..] : s;
    }

    public static string Hash(string normalized) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
}
