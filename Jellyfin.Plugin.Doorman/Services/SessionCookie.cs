using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.Doorman.Oidc;
using Jellyfin.Plugin.Doorman.Store;
using Microsoft.AspNetCore.Http;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Signed cookie for Doorman's own pages (device approval, app passwords). Separate from Jellyfin's tokens,
/// valid for 15 minutes, HttpOnly. Signed with a random key kept in the store.
/// </summary>
public static class SessionCookie
{
    public const string Name = "doorman_session";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    public static void Issue(HttpContext ctx, Guid userId, string providerId)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new CookiePayload
        {
            U = userId,
            P = providerId,
            Exp = DateTimeOffset.UtcNow.Add(Lifetime).ToUnixTimeSeconds()
        });
        var body = JwtValidator.Base64UrlEncode(payload);
        var sig = JwtValidator.Base64UrlEncode(HMACSHA256.HashData(DoormanStore.Instance.SigningKey, Encoding.ASCII.GetBytes(body)));
        ctx.Response.Cookies.Append(Name, body + "." + sig, Options(ctx, Lifetime));
    }

    public static void Clear(HttpContext ctx) => ctx.Response.Cookies.Delete(Name, Options(ctx, TimeSpan.Zero));

    public static (Guid UserId, string ProviderId)? Read(HttpContext ctx)
    {
        if (!ctx.Request.Cookies.TryGetValue(Name, out var value) || string.IsNullOrEmpty(value))
        {
            return null;
        }

        var parts = value.Split('.');
        if (parts.Length != 2)
        {
            return null;
        }

        try
        {
            var expected = HMACSHA256.HashData(DoormanStore.Instance.SigningKey, Encoding.ASCII.GetBytes(parts[0]));
            if (!CryptographicOperations.FixedTimeEquals(expected, JwtValidator.Base64UrlDecode(parts[1])))
            {
                return null;
            }

            var p = JsonSerializer.Deserialize<CookiePayload>(JwtValidator.Base64UrlDecode(parts[0]));
            if (p is null || DateTimeOffset.FromUnixTimeSeconds(p.Exp) < DateTimeOffset.UtcNow)
            {
                return null;
            }

            return (p.U, p.P);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }

    private static CookieOptions Options(HttpContext ctx, TimeSpan maxAge) => new()
    {
        HttpOnly = true,
        Secure = ctx.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        Path = ctx.Request.PathBase.HasValue ? ctx.Request.PathBase.Value : "/",
        MaxAge = maxAge,
        IsEssential = true,
    };

    private sealed class CookiePayload
    {
        public Guid U { get; set; }

        public string P { get; set; } = string.Empty;

        public long Exp { get; set; }
    }
}
