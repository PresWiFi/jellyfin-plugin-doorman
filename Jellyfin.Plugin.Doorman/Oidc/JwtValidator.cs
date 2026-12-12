using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Jellyfin.Plugin.Doorman.Oidc;

/// <summary>
/// Minimal JWS (compact) verification for ID tokens: RS256/384/512, PS256/384/512, ES256/384/512, HS256/384/512.
/// No external dependencies, so the plugin can't clash with assemblies Jellyfin already loads.
/// </summary>
public static class JwtValidator
{
    public static byte[] Base64UrlDecode(string s)
    {
        var t = s.Replace('-', '+').Replace('_', '/');
        switch (t.Length % 4)
        {
            case 2: t += "=="; break;
            case 3: t += "="; break;
        }

        return Convert.FromBase64String(t);
    }

    public static string Base64UrlEncode(byte[] data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// Verifies the signature and standard claims, and returns the payload.
    /// </summary>
    /// <exception cref="OidcException">On any failure.</exception>
    public static JsonElement Validate(
        string token,
        JsonElement jwks,
        string clientSecret,
        string expectedIssuer,
        string expectedAudience,
        string? expectedNonce,
        DateTimeOffset now)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            throw new OidcException("ID token is not a compact JWS.");
        }

        JsonElement header;
        JsonElement payload;
        try
        {
            header = JsonDocument.Parse(Base64UrlDecode(parts[0])).RootElement;
            payload = JsonDocument.Parse(Base64UrlDecode(parts[1])).RootElement;
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            throw new OidcException("ID token is malformed.", ex);
        }

        var alg = header.TryGetProperty("alg", out var a) ? a.GetString() ?? string.Empty : string.Empty;
        var kid = header.TryGetProperty("kid", out var k) ? k.GetString() : null;
        var signedData = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        var signature = Base64UrlDecode(parts[2]);

        if (!VerifySignature(alg, kid, signedData, signature, jwks, clientSecret))
        {
            throw new OidcException("ID token signature is invalid (alg " + alg + ").");
        }

        var iss = GetString(payload, "iss");
        if (!string.Equals(iss?.TrimEnd('/'), expectedIssuer.TrimEnd('/'), StringComparison.Ordinal))
        {
            throw new OidcException("ID token issuer '" + iss + "' does not match '" + expectedIssuer + "'.");
        }

        var audiences = GetAudiences(payload);
        if (!audiences.Contains(expectedAudience, StringComparer.Ordinal))
        {
            throw new OidcException("ID token audience does not include the client ID.");
        }

        if (audiences.Count > 1)
        {
            var azp = GetString(payload, "azp");
            if (azp is not null && !string.Equals(azp, expectedAudience, StringComparison.Ordinal))
            {
                throw new OidcException("ID token azp does not match the client ID.");
            }
        }

        var skew = TimeSpan.FromMinutes(2);
        if (!payload.TryGetProperty("exp", out var exp) || !exp.TryGetInt64(out var expUnix)
            || DateTimeOffset.FromUnixTimeSeconds(expUnix) + skew < now)
        {
            throw new OidcException("ID token has expired.");
        }

        if (payload.TryGetProperty("nbf", out var nbf) && nbf.TryGetInt64(out var nbfUnix)
            && DateTimeOffset.FromUnixTimeSeconds(nbfUnix) - skew > now)
        {
            throw new OidcException("ID token is not valid yet.");
        }

        if (expectedNonce is not null && !string.Equals(GetString(payload, "nonce"), expectedNonce, StringComparison.Ordinal))
        {
            throw new OidcException("ID token nonce does not match.");
        }

        if (string.IsNullOrEmpty(GetString(payload, "sub")))
        {
            throw new OidcException("ID token has no subject.");
        }

        return payload.Clone();
    }

    private static string? GetString(JsonElement e, string name)
        => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static List<string> GetAudiences(JsonElement payload)
    {
        var list = new List<string>();
        if (!payload.TryGetProperty("aud", out var aud))
        {
            return list;
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            list.Add(aud.GetString()!);
        }
        else if (aud.ValueKind == JsonValueKind.Array)
        {
            list.AddRange(aud.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!));
        }

        return list;
    }

    private static HashAlgorithmName HashFor(string alg) => alg[2..] switch
    {
        "256" => HashAlgorithmName.SHA256,
        "384" => HashAlgorithmName.SHA384,
        "512" => HashAlgorithmName.SHA512,
        _ => throw new OidcException("Unsupported algorithm " + alg + ".")
    };

    private static bool VerifySignature(string alg, string? kid, byte[] data, byte[] sig, JsonElement jwks, string clientSecret)
    {
        if (alg.Length != 5)
        {
            return false; // rejects "none" and anything unexpected
        }

        var family = alg[..2];
        var hash = HashFor(alg);

        if (family == "HS")
        {
            if (string.IsNullOrEmpty(clientSecret))
            {
                return false;
            }

            var key = Encoding.UTF8.GetBytes(clientSecret);
            byte[] mac = alg switch
            {
                "HS256" => HMACSHA256.HashData(key, data),
                "HS384" => HMACSHA384.HashData(key, data),
                _ => HMACSHA512.HashData(key, data),
            };
            return CryptographicOperations.FixedTimeEquals(mac, sig);
        }

        if (!jwks.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var jwk in keys.EnumerateArray())
        {
            var kty = jwk.TryGetProperty("kty", out var kt) ? kt.GetString() : null;
            var jkid = jwk.TryGetProperty("kid", out var jk) ? jk.GetString() : null;
            var use = jwk.TryGetProperty("use", out var u) ? u.GetString() : null;
            if (kid is not null && jkid is not null && kid != jkid)
            {
                continue;
            }

            if (use is not null && use != "sig")
            {
                continue;
            }

            try
            {
                if ((family == "RS" || family == "PS") && kty == "RSA")
                {
                    using var rsa = RSA.Create();
                    rsa.ImportParameters(new RSAParameters
                    {
                        Modulus = Base64UrlDecode(jwk.GetProperty("n").GetString()!),
                        Exponent = Base64UrlDecode(jwk.GetProperty("e").GetString()!)
                    });
                    var padding = family == "RS" ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
                    if (rsa.VerifyData(data, sig, hash, padding))
                    {
                        return true;
                    }
                }
                else if (family == "ES" && kty == "EC")
                {
                    var crv = jwk.GetProperty("crv").GetString();
                    var curve = crv switch
                    {
                        "P-256" => ECCurve.NamedCurves.nistP256,
                        "P-384" => ECCurve.NamedCurves.nistP384,
                        "P-521" => ECCurve.NamedCurves.nistP521,
                        _ => throw new OidcException("Unsupported curve " + crv + ".")
                    };
                    using var ec = ECDsa.Create(new ECParameters
                    {
                        Curve = curve,
                        Q = new ECPoint
                        {
                            X = Base64UrlDecode(jwk.GetProperty("x").GetString()!),
                            Y = Base64UrlDecode(jwk.GetProperty("y").GetString()!)
                        }
                    });
                    if (ec.VerifyData(data, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex) when (ex is CryptographicException or KeyNotFoundException or FormatException)
            {
                // Bad key in the set; try the next one.
            }
        }

        return false;
    }
}

/// <summary>
/// An OpenID Connect protocol or validation failure.
/// </summary>
public class OidcException : Exception
{
    public OidcException(string message)
        : base(message)
    {
    }

    public OidcException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
