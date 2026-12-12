using System;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Adds the "Sign in with ..." buttons to GET /Branding/Configuration, only for clients that render the
/// login disclaimer as HTML (the web client and apps built on it). Native apps such as Swiftfin show the
/// disclaimer as plain text, so they get the admin's disclaimer plus a plain-text Quick Connect hint.
/// </summary>
public partial class BrandingFilter : IAsyncResultFilter
{
    /// <summary>Client names (from the MediaBrowser authorization header) that render HTML disclaimers.</summary>
    public static readonly string[] HtmlClients =
    {
        "Jellyfin Web", "Jellyfin Media Player", "Jellyfin Desktop", "Jellyfin Android", "Jellyfin iOS",
    };

    public async Task OnResultExecutionAsync(ResultExecutingContext context, ResultExecutionDelegate next)
    {
        if (context.ActionDescriptor is ControllerActionDescriptor { ControllerName: "Branding", ActionName: "GetBrandingOptions" }
            && context.Result is ObjectResult { Value: { } dto }
            && Plugin.Instance is { } plugin)
        {
            context.HttpContext.Response.Headers.Append("Vary", "Authorization, X-Emby-Authorization");
            var cfg = plugin.Configuration;
            var request = context.HttpContext.Request;
            var prop = dto.GetType().GetProperty("LoginDisclaimer");
            var client = ClientName(request);
            if (prop is { CanRead: true, CanWrite: true } && client is not null)
            {
                var text = (prop.GetValue(dto) as string ?? string.Empty).Trim();
                if (IsHtmlClient(client))
                {
                    var buttons = LoginPageInjector.BuildButtonsHtml(cfg);
                    if (buttons.Length > 0)
                    {
                        prop.SetValue(dto, text.Length == 0 ? buttons : buttons + "\n\n" + text);
                    }
                }
                else
                {
                    var hint = NativeHint(cfg, BaseUrl(cfg, request));
                    if (hint.Length > 0)
                    {
                        prop.SetValue(dto, text.Length == 0 ? hint : text + "\n\n" + hint);
                    }
                }
            }
        }

        await next().ConfigureAwait(false);
    }

    /// <summary>Gets the client name from the request's authorization header, or null.</summary>
    /// <param name="request">The request.</param>
    /// <returns>The client name.</returns>
    public static string? ClientName(HttpRequest request)
    {
        foreach (var name in new[] { "Authorization", "X-Emby-Authorization" })
        {
            var value = request.Headers[name].ToString();
            var m = ClientRegex().Match(value);
            if (m.Success)
            {
                return Uri.UnescapeDataString(m.Groups[1].Value);
            }
        }

        return null;
    }

    /// <summary>Whether a client name is one that renders the disclaimer as HTML.</summary>
    /// <param name="client">The client name.</param>
    /// <returns>True for the web client and apps built on it.</returns>
    public static bool IsHtmlClient(string? client)
        => client is not null && HtmlClients.Contains(client, StringComparer.OrdinalIgnoreCase);

    /// <summary>Builds the plain-text hint for apps that can't show buttons, or empty when it is off.</summary>
    /// <param name="cfg">The plugin configuration.</param>
    /// <param name="baseUrl">The server's public base URL.</param>
    /// <returns>The hint text.</returns>
    public static string NativeHint(Configuration.PluginConfiguration cfg, string baseUrl)
    {
        if (!cfg.EnableDeviceLink || string.IsNullOrWhiteSpace(cfg.NativeAppHint))
        {
            return string.Empty;
        }

        var url = baseUrl.TrimEnd('/') + "/Doorman/Device";
        if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = url[8..];
        }

        return cfg.NativeAppHint.Trim().Replace("{url}", url, StringComparison.OrdinalIgnoreCase);
    }

    private static string BaseUrl(Configuration.PluginConfiguration cfg, HttpRequest request)
        => string.IsNullOrWhiteSpace(cfg.PublicBaseUrl)
            ? request.Scheme + "://" + request.Host + request.PathBase
            : cfg.PublicBaseUrl.TrimEnd('/');

    [GeneratedRegex("(?:^|[\\s,])Client=\"([^\"]*)\"", RegexOptions.IgnoreCase)]
    private static partial Regex ClientRegex();
}
