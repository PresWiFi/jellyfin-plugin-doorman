using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Helpers to read claims. A claim name may be a dotted path into nested objects, e.g. "realm_access.roles" (Keycloak).
/// </summary>
public static class Claims
{
    public static JsonElement? Get(IReadOnlyDictionary<string, JsonElement> claims, string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        if (claims.TryGetValue(name, out var direct))
        {
            return direct;
        }

        var parts = name.Split('.');
        if (!claims.TryGetValue(parts[0], out var cur))
        {
            return null;
        }

        foreach (var part in parts.Skip(1))
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(part, out cur))
            {
                return null;
            }
        }

        return cur;
    }

    public static string? GetString(IReadOnlyDictionary<string, JsonElement> claims, string name)
    {
        var v = Get(claims, name);
        return v?.ValueKind switch
        {
            JsonValueKind.String => v.Value.GetString(),
            JsonValueKind.Number => v.Value.GetRawText(),
            _ => null
        };
    }

    public static HashSet<string> GetList(IReadOnlyDictionary<string, JsonElement> claims, string name)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var v = Get(claims, name);
        if (v is null)
        {
            return set;
        }

        if (v.Value.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in v.Value.EnumerateArray())
            {
                if (e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString()))
                {
                    set.Add(e.GetString()!);
                }
            }
        }
        else if (v.Value.ValueKind == JsonValueKind.String)
        {
            foreach (var g in v.Value.GetString()!.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                set.Add(g);
            }
        }

        return set;
    }
}
