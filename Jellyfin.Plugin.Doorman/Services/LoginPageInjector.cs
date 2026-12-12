using System;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.Doorman.Configuration;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Model.Branding;
using MediaBrowser.Model.Plugins;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Services;

/// <summary>
/// Keeps Doorman's login-page CSS in the branding CustomCss (between marker comments) and removes button HTML
/// that older versions stored in the login disclaimer. The buttons themselves are added per request by
/// <see cref="BrandingFilter"/>, only for clients that render HTML. Re-applied when the config changes.
/// </summary>
/// <remarks>
/// The web client renders the disclaimer through markdown-it and DOMPurify and forces links to open in a
/// new tab, so the buttons are tiny GET forms instead of links.
/// </remarks>
public class LoginPageInjector : IHostedService
{
    private const string HtmlStart = "<!-- doorman:start -->";
    private const string HtmlEnd = "<!-- doorman:end -->";
    private const string CssStart = "/* doorman:start */";
    private const string CssEnd = "/* doorman:end */";

    private readonly IServerConfigurationManager _config;
    private readonly ILogger<LoginPageInjector> _logger;

    public LoginPageInjector(IServerConfigurationManager config, ILogger<LoginPageInjector> logger)
    {
        _config = config;
        _logger = logger;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Plugin.Instance is { } plugin)
        {
            plugin.ConfigurationChanged += OnConfigurationChanged;
            Apply(plugin.Configuration);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        if (Plugin.Instance is { } plugin)
        {
            plugin.ConfigurationChanged -= OnConfigurationChanged;
        }

        return Task.CompletedTask;
    }

    public static string BuildButtonsHtml(PluginConfiguration cfg)
    {
        var providers = cfg.Providers.Where(p => p.Enabled && !string.IsNullOrWhiteSpace(p.Id)).ToList();
        if (!cfg.InjectLoginButtons || providers.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        sb.Append(HtmlStart).Append("<div class=\"doorman-sso\">");
        foreach (var p in providers)
        {
            var label = string.IsNullOrWhiteSpace(p.DisplayName) ? p.Id : p.DisplayName;
            sb.Append("<form class=\"doorman-form\" method=\"get\" action=\"../Doorman/Start/")
                .Append(WebUtility.UrlEncode(p.Id))
                .Append("\"><button type=\"submit\" class=\"raised block button-submit emby-button doorman-button\">Sign in with ")
                .Append(WebUtility.HtmlEncode(label))
                .Append("</button></form>");
        }

        sb.Append("</div>").Append(HtmlEnd);
        return sb.ToString();
    }

    public static string BuildCss(PluginConfiguration cfg)
    {
        if (!cfg.InjectLoginButtons)
        {
            return string.Empty;
        }

        var css = "#loginPage .loginDisclaimer:has(.doorman-sso){width:100%;text-align:center}#loginPage .doorman-sso{margin:0 0 1.5em}#loginPage .doorman-form{display:block;margin:0 0 .5em}#loginPage .doorman-button{display:block;width:100%;margin:0}";
        if (cfg.HidePasswordLogin)
        {
            css += "#loginPage .visualLoginForm,#loginPage .btnManual,#loginPage .btnForgotPassword{display:none!important}";
        }

        return CssStart + css + CssEnd;
    }

    public static string Merge(string? existing, string block, string start, string end)
    {
        var text = existing ?? string.Empty;
        var s = text.IndexOf(start, StringComparison.Ordinal);
        var e = text.IndexOf(end, StringComparison.Ordinal);
        if (s >= 0 && e > s)
        {
            text = text[..s] + text[(e + end.Length)..];
        }

        text = text.Trim();
        if (block.Length == 0)
        {
            return text;
        }

        return text.Length == 0 ? block : block + "\n\n" + text;
    }

    private void OnConfigurationChanged(object? sender, BasePluginConfiguration e)
    {
        if (e is PluginConfiguration cfg)
        {
            Apply(cfg);
        }
    }

    private void Apply(PluginConfiguration cfg)
    {
        try
        {
            var branding = _config.GetConfiguration<BrandingOptions>("branding");
            var disclaimer = Merge(branding.LoginDisclaimer, string.Empty, HtmlStart, HtmlEnd);
            var css = Merge(branding.CustomCss, BuildCss(cfg), CssStart, CssEnd);
            if (disclaimer == (branding.LoginDisclaimer ?? string.Empty).Trim() && css == (branding.CustomCss ?? string.Empty).Trim())
            {
                return;
            }

            branding.LoginDisclaimer = disclaimer;
            branding.CustomCss = css;
            _config.SaveConfiguration("branding", branding);
            _logger.LogInformation("Doorman: updated login page buttons");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Doorman: could not update the login page branding");
        }
    }
}
