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
/// disclaimer as plain text, so they get the admin's disclaimer unchanged.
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
            var buttons = LoginPageInjector.BuildButtonsHtml(plugin.Configuration);
            var prop = dto.GetType().GetProperty("LoginDisclaimer");
            if (buttons.Length > 0 && prop is { CanRead: true, CanWrite: true } && RendersHtml(context.HttpContext.Request))
            {
                var text = (prop.GetValue(dto) as string ?? string.Empty).Trim();
                prop.SetValue(dto, text.Length == 0 ? buttons : buttons + "\n\n" + text);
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

    private static bool RendersHtml(HttpRequest request) => IsHtmlClient(ClientName(request));

    [GeneratedRegex("(?:^|[\\s,])Client=\"([^\"]*)\"", RegexOptions.IgnoreCase)]
    private static partial Regex ClientRegex();
}
