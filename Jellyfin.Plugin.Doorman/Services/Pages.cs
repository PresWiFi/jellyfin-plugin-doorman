using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Reflection;
using System.Text;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Renders Doorman's standalone pages from embedded HTML templates. {{name}} is HTML-encoded, {{{name}}} is raw.
/// </summary>
public static class Pages
{
    private static readonly ConcurrentDictionary<string, string> Cache = new(StringComparer.Ordinal);

    public static string Render(string template, IDictionary<string, string>? values = null, IDictionary<string, string>? raw = null)
    {
        var html = Cache.GetOrAdd(template, Load);
        var layout = Cache.GetOrAdd("layout.html", Load);
        html = layout.Replace("{{{body}}}", html, StringComparison.Ordinal);
        if (raw is not null)
        {
            foreach (var kv in raw)
            {
                html = html.Replace("{{{" + kv.Key + "}}}", kv.Value, StringComparison.Ordinal);
            }
        }

        if (values is not null)
        {
            foreach (var kv in values)
            {
                html = html.Replace("{{" + kv.Key + "}}", WebUtility.HtmlEncode(kv.Value), StringComparison.Ordinal);
            }
        }

        return html;
    }

    public static string Message(string title, string message, string? linkUrl = null, string? linkText = null)
    {
        var link = linkUrl is null ? string.Empty : "<p><a class=\"btn\" href=\"" + WebUtility.HtmlEncode(linkUrl) + "\">" + WebUtility.HtmlEncode(linkText ?? "Continue") + "</a></p>";
        return Render("message.html", new Dictionary<string, string> { ["title"] = title, ["message"] = message }, new Dictionary<string, string> { ["link"] = link });
    }

    /// <summary>Encodes a value for use inside a JavaScript string literal in a script block.</summary>
    public static string Js(string value)
    {
        var sb = new StringBuilder("\"");
        foreach (var c in value)
        {
            if (char.IsLetterOrDigit(c) || c == '-' || c == '_' || c == '.' || c == ' ' || c == '/' || c == ':')
            {
                sb.Append(c);
            }
            else
            {
                sb.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return sb.Append('"').ToString();
    }

    private static string Load(string name)
    {
        var asm = Assembly.GetExecutingAssembly();
        using var s = asm.GetManifestResourceStream("Jellyfin.Plugin.Doorman.Web." + name)
            ?? throw new FileNotFoundException("Embedded page not found: " + name);
        using var r = new StreamReader(s);
        return r.ReadToEnd();
    }
}
