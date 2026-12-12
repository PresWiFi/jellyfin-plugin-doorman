using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Mime;
using System.Security;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.Doorman.Configuration;
using Jellyfin.Plugin.Doorman.Oidc;
using Jellyfin.Plugin.Doorman.Services;
using Jellyfin.Plugin.Doorman.Store;
using MediaBrowser.Common.Extensions;
using MediaBrowser.Common.Net;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.QuickConnect;
using MediaBrowser.Controller.Session;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Api;

/// <summary>
/// Public Doorman endpoints: the OIDC flow, web sign-in, the Quick Connect bridge and app password self-service.
/// </summary>
[ApiController]
[Route("Doorman")]
public class DoormanController : ControllerBase
{
    private const string CsrfHeader = "X-Doorman";

    private readonly OidcClient _oidc;
    private readonly StateCache _state;
    private readonly UserProvisioner _provisioner;
    private readonly ISessionManager _sessionManager;
    private readonly IQuickConnect _quickConnect;
    private readonly IUserManager _userManager;
    private readonly INetworkManager _networkManager;
    private readonly ILogger<DoormanController> _logger;

    public DoormanController(
        OidcClient oidc,
        StateCache state,
        UserProvisioner provisioner,
        ISessionManager sessionManager,
        IQuickConnect quickConnect,
        IUserManager userManager,
        INetworkManager networkManager,
        ILogger<DoormanController> logger)
    {
        _oidc = oidc;
        _state = state;
        _provisioner = provisioner;
        _sessionManager = sessionManager;
        _quickConnect = quickConnect;
        _userManager = userManager;
        _networkManager = networkManager;
        _logger = logger;
    }

    private static PluginConfiguration Config => Plugin.Instance!.Configuration;

    private string Root => Request.PathBase.HasValue ? Request.PathBase.Value! : string.Empty;

    // ------------------------------------------------------------------ OIDC flow

    /// <summary>Starts sign-in with a provider.</summary>
    [HttpGet("Start/{providerId}")]
    public async Task<IActionResult> Start(
        [FromRoute] string providerId,
        [FromQuery] string? purpose,
        [FromQuery] string? code,
        CancellationToken ct)
    {
        var provider = FindProvider(providerId);
        if (provider is null)
        {
            return Html(Pages.Message("Sign-in unavailable", "There is no enabled sign-in provider called '" + providerId + "'."), 404);
        }

        var p = ParsePurpose(purpose);
        if (p == SignInPurpose.Device && !Config.EnableDeviceLink)
        {
            return Html(Pages.Message("Not available", "Signing in other devices is turned off on this server."), 404);
        }

        if (p == SignInPurpose.Passwords && !Config.EnableAppPasswords)
        {
            return Html(Pages.Message("Not available", "App passwords are turned off on this server."), 404);
        }

        var redirectUri = RedirectUri(provider);
        var verifier = OidcClient.CreatePkceVerifier();
        var nonce = StateCache.NewToken();
        var state = _state.AddAuth(new PendingAuth(provider.Id, verifier, nonce, p, redirectUri, CleanCode(code), DateTime.UtcNow.AddMinutes(10)));
        try
        {
            return Redirect(await _oidc.BuildAuthorizeUrlAsync(provider, redirectUri, state, nonce, verifier, ct).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is OidcException or System.Net.Http.HttpRequestException or JsonException or TaskCanceledException)
        {
            _logger.LogError(ex, "Doorman: could not start sign-in with {Provider}", provider.Id);
            return Html(Pages.Message("Sign-in unavailable", "Could not reach " + Label(provider) + ". Try again later."), 502);
        }
    }

    /// <summary>The redirect URI registered with the identity provider.</summary>
    [HttpGet("Callback/{providerId}")]
    public async Task<IActionResult> Callback(
        [FromRoute] string providerId,
        [FromQuery] string? code,
        [FromQuery] string? state,
        [FromQuery] string? error,
        [FromQuery(Name = "error_description")] string? errorDescription,
        CancellationToken ct)
    {
        var pending = string.IsNullOrEmpty(state) ? null : _state.TakeAuth(state);
        var provider = FindProvider(providerId);
        if (pending is null || provider is null || pending.ProviderId != provider.Id)
        {
            return Html(Pages.Message("Sign-in expired", "This sign-in link has expired or was already used. Start again.", Root + "/web/index.html", "Back to Jellyfin"), 400);
        }

        if (!string.IsNullOrEmpty(error))
        {
            _logger.LogInformation("Doorman: {Provider} returned error {Error}: {Description}", provider.Id, error, errorDescription);
            return Html(Pages.Message("Sign-in cancelled", Label(provider) + " did not sign you in" + (string.IsNullOrEmpty(errorDescription) ? "." : ": " + errorDescription), Root + "/web/index.html", "Back to Jellyfin"), 400);
        }

        if (string.IsNullOrEmpty(code))
        {
            return Html(Pages.Message("Sign-in failed", "The identity provider did not return a code."), 400);
        }

        Dictionary<string, JsonElement> claims;
        try
        {
            claims = await _oidc.RedeemCodeAsync(provider, code, pending.RedirectUri, pending.Verifier, pending.Nonce, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OidcException or System.Net.Http.HttpRequestException or JsonException or TaskCanceledException)
        {
            _logger.LogError(ex, "Doorman: sign-in with {Provider} failed", provider.Id);
            return Html(Pages.Message("Sign-in failed", "Could not complete sign-in with " + Label(provider) + ". An administrator can find the reason in the server log."), 502);
        }

        var result = await _provisioner.ResolveAsync(provider, claims).ConfigureAwait(false);
        if (result.Status == ProvisionStatus.PendingApproval)
        {
            return Html(Pages.Message("Waiting for approval", result.Message), 403);
        }

        if (result.Status == ProvisionStatus.Denied || result.User is null)
        {
            return Html(Pages.Message("Access denied", result.Message), 403);
        }

        var user = result.User;
        if (!_userManager.GetUserDto(user).Policy.EnableRemoteAccess && !_networkManager.IsInLocalNetwork(HttpContext.GetNormalizedRemoteIP()))
        {
            return Html(Pages.Message("Access denied", "Your account can only be used from the local network."), 403);
        }

        switch (pending.Purpose)
        {
            case SignInPurpose.Device:
                SessionCookie.Issue(HttpContext, user.Id, provider.Id);
                return Redirect(Root + "/Doorman/Device" + (pending.DeviceCode is null ? string.Empty : "?code=" + Uri.EscapeDataString(pending.DeviceCode)));
            case SignInPurpose.Passwords:
                SessionCookie.Issue(HttpContext, user.Id, provider.Id);
                return Redirect(Root + "/Doorman/Passwords");
            default:
                var ticket = _state.AddTicket(user.Id);
                return Html(Pages.Render(
                    "complete.html",
                    new Dictionary<string, string> { ["title"] = "Signing in", ["username"] = user.Username },
                    new Dictionary<string, string> { ["ticketJs"] = Pages.Js(ticket), ["rootJs"] = Pages.Js(Root) }));
        }
    }

    /// <summary>Trades a one-time ticket from the callback page for a Jellyfin session on this browser.</summary>
    [HttpPost("Session")]
    [Consumes(MediaTypeNames.Application.Json)]
    public async Task<IActionResult> CreateSession([FromBody] SessionRequest body)
    {
        var ticket = string.IsNullOrEmpty(body.Ticket) ? null : _state.TakeTicket(body.Ticket);
        if (ticket is null)
        {
            return ApiJson.Result(new { error = "Ticket expired. Sign in again." }, 401);
        }

        try
        {
            var auth = await _sessionManager.AuthenticateDirect(new AuthenticationRequest
            {
                UserId = ticket.UserId,
                App = Clip(body.AppName, "Jellyfin Web"),
                AppVersion = Clip(body.AppVersion, "0"),
                DeviceId = Clip(body.DeviceId, StateCache.NewToken()),
                DeviceName = Clip(body.DeviceName, "Web Browser"),
                RemoteEndPoint = HttpContext.GetNormalizedRemoteIP().ToString(),
            }).ConfigureAwait(false);
            return ApiJson.Result(auth);
        }
        catch (Exception ex) when (ex is AuthenticationException or SecurityException)
        {
            _logger.LogWarning(ex, "Doorman: session refused for user {UserId}", ticket.UserId);
            return ApiJson.Result(new { error = ex.Message }, 403);
        }
    }

    /// <summary>Lists enabled providers (for Doorman's own pages).</summary>
    [HttpGet("Providers")]
    public IActionResult Providers()
        => ApiJson.Result(Config.Providers.Where(p => p.Enabled).Select(p => new { p.Id, DisplayName = Label(p) }));

    // ------------------------------------------------------------------ Quick Connect bridge

    /// <summary>Page where a signed-in user enters the code shown on a TV.</summary>
    [HttpGet("Device")]
    public IActionResult DevicePage([FromQuery] string? code)
    {
        if (!Config.EnableDeviceLink)
        {
            return Html(Pages.Message("Not available", "Signing in other devices is turned off on this server."), 404);
        }

        var session = SessionCookie.Read(HttpContext);
        var user = session is null ? null : _userManager.GetUserById(session.Value.UserId);
        if (user is null)
        {
            return Html(Pages.Render(
                "choose.html",
                new Dictionary<string, string> { ["title"] = "Sign in a TV or other device", ["intro"] = "Sign in first, then enter the code your TV shows." },
                new Dictionary<string, string> { ["buttons"] = ProviderButtons("device", CleanCode(code)) }));
        }

        return Html(Pages.Render(
            "device.html",
            new Dictionary<string, string>
            {
                ["title"] = "Sign in a TV or other device",
                ["username"] = user.Username,
                ["code"] = CleanCode(code) ?? string.Empty,
                ["qcState"] = _quickConnect.IsEnabled ? "on" : "off",
            },
            new Dictionary<string, string> { ["rootJs"] = Pages.Js(Root) }));
    }

    /// <summary>Approves a Quick Connect code as the signed-in user.</summary>
    [HttpPost("Device/Authorize")]
    [Consumes(MediaTypeNames.Application.Json)]
    public async Task<IActionResult> AuthorizeDevice([FromBody] CodeRequest body)
    {
        if (!Config.EnableDeviceLink || !HasCsrfHeader())
        {
            return ApiJson.Result(new { error = "Not available." }, 400);
        }

        var session = SessionCookie.Read(HttpContext);
        if (session is null || _userManager.GetUserById(session.Value.UserId) is not { } user)
        {
            return ApiJson.Result(new { error = "Your sign-in expired. Reload the page." }, 401);
        }

        if (!_quickConnect.IsEnabled)
        {
            return ApiJson.Result(new { error = "Quick Connect is turned off on this server. An administrator can enable it in Dashboard > General." }, 400);
        }

        var code = CleanCode(body.Code);
        if (code is null)
        {
            return ApiJson.Result(new { error = "Enter the code shown on your device." }, 400);
        }

        try
        {
            await _quickConnect.AuthorizeRequest(user.Id, code).ConfigureAwait(false);
            _logger.LogInformation("Doorman: {User} approved a Quick Connect device", user.Username);
            return ApiJson.Result(new { ok = true });
        }
        catch (ResourceNotFoundException)
        {
            return ApiJson.Result(new { error = "That code wasn't found or has expired. Check the code on your TV." }, 404);
        }
        catch (InvalidOperationException)
        {
            return ApiJson.Result(new { error = "That code was already used." }, 400);
        }
        catch (Exception ex) when (ex is AuthenticationException or SecurityException)
        {
            return ApiJson.Result(new { error = ex.Message }, 403);
        }
    }

    // ------------------------------------------------------------------ app passwords

    /// <summary>App password self-service page.</summary>
    [HttpGet("Passwords")]
    public IActionResult PasswordsPage()
    {
        if (!Config.EnableAppPasswords)
        {
            return Html(Pages.Message("Not available", "App passwords are turned off on this server."), 404);
        }

        var session = SessionCookie.Read(HttpContext);
        var user = session is null ? null : _userManager.GetUserById(session.Value.UserId);
        if (user is null)
        {
            return Html(Pages.Render(
                "choose.html",
                new Dictionary<string, string> { ["title"] = "App passwords", ["intro"] = "Sign in to create a password for an app that can't use single sign-on, such as Infuse." },
                new Dictionary<string, string> { ["buttons"] = ProviderButtons("passwords", null) }));
        }

        return Html(Pages.Render(
            "passwords.html",
            new Dictionary<string, string> { ["title"] = "App passwords", ["username"] = user.Username },
            new Dictionary<string, string> { ["rootJs"] = Pages.Js(Root) }));
    }

    /// <summary>Lists the signed-in user's app passwords.</summary>
    [HttpGet("Api/AppPasswords")]
    public IActionResult ListAppPasswords()
    {
        if (CurrentUserId() is not { } uid)
        {
            return ApiJson.Result(new { error = "Your sign-in expired. Reload the page." }, 401);
        }

        var user = _userManager.GetUserById(uid)!;
        var usesDoorman = string.Equals(user.AuthenticationProviderId, Auth.DoormanAuthenticationProvider.ProviderId, StringComparison.Ordinal);
        return ApiJson.Result(new
        {
            username = user.Username,
            worksForThisAccount = usesDoorman,
            max = Config.MaxAppPasswordsPerUser,
            passwords = DoormanStore.Instance.GetAppPasswords(uid)
                .OrderByDescending(p => p.Created)
                .Select(p => new { p.Id, p.Label, p.Hint, p.Created, p.LastUsed, p.Expires })
        });
    }

    /// <summary>Creates an app password. The plaintext is returned once.</summary>
    [HttpPost("Api/AppPasswords")]
    [Consumes(MediaTypeNames.Application.Json)]
    public IActionResult CreateAppPassword([FromBody] LabelRequest body)
    {
        if (!Config.EnableAppPasswords || !HasCsrfHeader())
        {
            return ApiJson.Result(new { error = "Not available." }, 400);
        }

        if (CurrentUserId() is not { } uid)
        {
            return ApiJson.Result(new { error = "Your sign-in expired. Reload the page." }, 401);
        }

        if (DoormanStore.Instance.GetAppPasswords(uid).Count >= Config.MaxAppPasswordsPerUser)
        {
            return ApiJson.Result(new { error = "You have the maximum number of app passwords. Revoke one first." }, 400);
        }

        var (record, plaintext) = DoormanStore.Instance.CreateAppPassword(uid, body.Label ?? string.Empty, Config.AppPasswordMaxAgeDays);
        _logger.LogInformation("Doorman: app password '{Label}' created for user {UserId}", record.Label, uid);
        return ApiJson.Result(new { record.Id, record.Label, password = plaintext, username = _userManager.GetUserById(uid)!.Username, record.Expires });
    }

    /// <summary>Revokes one of the signed-in user's app passwords.</summary>
    [HttpDelete("Api/AppPasswords/{id}")]
    public IActionResult RevokeAppPassword([FromRoute] Guid id)
    {
        if (!HasCsrfHeader())
        {
            return ApiJson.Result(new { error = "Bad request." }, 400);
        }

        if (CurrentUserId() is not { } uid)
        {
            return ApiJson.Result(new { error = "Your sign-in expired. Reload the page." }, 401);
        }

        return DoormanStore.Instance.RevokeAppPassword(uid, id) ? ApiJson.Result(new { ok = true }) : ApiJson.Result(new { error = "Not found." }, 404);
    }

    /// <summary>Signs out of Doorman's pages.</summary>
    [HttpPost("Api/SignOut")]
    public IActionResult SignOutDoorman()
    {
        SessionCookie.Clear(HttpContext);
        return ApiJson.Result(new { ok = true });
    }

    // ------------------------------------------------------------------ helpers

    internal static ProviderConfig? FindProvider(string id)
        => Config.Providers.FirstOrDefault(p => p.Enabled && string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase));

    internal static string Label(ProviderConfig p) => string.IsNullOrWhiteSpace(p.DisplayName) ? p.Id : p.DisplayName;

    internal string RedirectUri(ProviderConfig provider)
    {
        var baseUrl = string.IsNullOrWhiteSpace(Config.PublicBaseUrl)
            ? Request.Scheme + "://" + Request.Host + Root
            : Config.PublicBaseUrl.TrimEnd('/');
        return baseUrl + "/Doorman/Callback/" + Uri.EscapeDataString(provider.Id);
    }

    private static SignInPurpose ParsePurpose(string? purpose) => purpose?.ToLowerInvariant() switch
    {
        "device" => SignInPurpose.Device,
        "passwords" => SignInPurpose.Passwords,
        _ => SignInPurpose.Login
    };

    /// <summary>Quick Connect codes are digits. Keep only those, and cap the length.</summary>
    private static string? CleanCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return null;
        }

        var digits = new string(code.Where(char.IsAsciiDigit).Take(12).ToArray());
        return digits.Length == 0 ? null : digits;
    }

    private static string Clip(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var v = value.Trim();
        return v.Length > 128 ? v[..128] : v;
    }

    private string ProviderButtons(string purpose, string? code)
    {
        var providers = Config.Providers.Where(p => p.Enabled).ToList();
        if (providers.Count == 0)
        {
            return "<p>No sign-in providers are set up yet.</p>";
        }

        return string.Concat(providers.Select(p =>
            "<a class=\"btn\" href=\"" + System.Net.WebUtility.HtmlEncode(Root + "/Doorman/Start/" + Uri.EscapeDataString(p.Id) + "?purpose=" + purpose + (code is null ? string.Empty : "&code=" + code)) + "\">Sign in with "
            + System.Net.WebUtility.HtmlEncode(Label(p)) + "</a>"));
    }

    private Guid? CurrentUserId()
    {
        var s = SessionCookie.Read(HttpContext);
        return s is not null && _userManager.GetUserById(s.Value.UserId) is not null ? s.Value.UserId : null;
    }

    private bool HasCsrfHeader() => Request.Headers.ContainsKey(CsrfHeader);

    private ContentResult Html(string html, int status = 200)
    {
        Response.Headers["Cache-Control"] = "no-store";
        Response.Headers["X-Frame-Options"] = "DENY";
        Response.Headers["Referrer-Policy"] = "no-referrer";
        return new ContentResult { Content = html, ContentType = "text/html; charset=utf-8", StatusCode = status };
    }
}

/// <summary>Body of POST /Doorman/Session.</summary>
public class SessionRequest
{
    public string? Ticket { get; set; }

    public string? DeviceId { get; set; }

    public string? DeviceName { get; set; }

    public string? AppName { get; set; }

    public string? AppVersion { get; set; }
}

/// <summary>Body with a Quick Connect code.</summary>
public class CodeRequest
{
    public string? Code { get; set; }
}

/// <summary>Body with a label.</summary>
public class LabelRequest
{
    public string? Label { get; set; }
}
