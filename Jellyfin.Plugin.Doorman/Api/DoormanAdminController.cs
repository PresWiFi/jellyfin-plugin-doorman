using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Jellyfin.Plugin.Doorman.Oidc;
using Jellyfin.Plugin.Doorman.Services;
using Jellyfin.Plugin.Doorman.Store;
using MediaBrowser.Common.Api;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller.Library;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.Doorman.Api;

/// <summary>
/// Administrator endpoints used by the Doorman dashboard page.
/// </summary>
[ApiController]
[Route("Doorman/Admin")]
[Authorize(Policy = Policies.RequiresElevation)]
public class DoormanAdminController : ControllerBase
{
    private readonly OidcClient _oidc;
    private readonly UserProvisioner _provisioner;
    private readonly IUserManager _userManager;
    private readonly IApplicationPaths _paths;
    private readonly ILogger<DoormanAdminController> _logger;

    public DoormanAdminController(OidcClient oidc, UserProvisioner provisioner, IUserManager userManager, IApplicationPaths paths, ILogger<DoormanAdminController> logger)
    {
        _oidc = oidc;
        _provisioner = provisioner;
        _userManager = userManager;
        _paths = paths;
        _logger = logger;
    }

    /// <summary>Redirect URIs to register with each provider, and the self-service page URLs.</summary>
    [HttpGet("Info")]
    public IActionResult Info()
    {
        var cfg = Plugin.Instance!.Configuration;
        var root = Request.PathBase.HasValue ? Request.PathBase.Value : string.Empty;
        var baseUrl = string.IsNullOrWhiteSpace(cfg.PublicBaseUrl) ? Request.Scheme + "://" + Request.Host + root : cfg.PublicBaseUrl.TrimEnd('/');
        return ApiJson.Result(new
        {
            baseUrl,
            callbackTemplate = baseUrl + "/Doorman/Callback/{id}",
            devicePage = baseUrl + "/Doorman/Device",
            passwordsPage = baseUrl + "/Doorman/Passwords",
        });
    }

    /// <summary>Fetches a provider's discovery document to check the issuer URL.</summary>
    [HttpPost("Test")]
    public async Task<IActionResult> Test([FromBody] Configuration.ProviderConfig provider, CancellationToken ct)
    {
        try
        {
            _oidc.ClearCache();
            var d = await _oidc.GetDiscoveryAsync(provider, ct).ConfigureAwait(false);
            return ApiJson.Result(new { ok = true, d.Issuer, d.AuthorizationEndpoint, d.TokenEndpoint, d.UserInfoEndpoint });
        }
        catch (Exception ex)
        {
            return ApiJson.Result(new { ok = false, error = ex.Message });
        }
    }

    /// <summary>Links to administrator accounts waiting for approval.</summary>
    [HttpGet("Pending")]
    public IActionResult Pending() => ApiJson.Result(DoormanStore.Instance.GetPending());

    [HttpPost("Pending/{id}/Approve")]
    public IActionResult Approve([FromRoute] Guid id)
    {
        var p = DoormanStore.Instance.TakePending(id);
        if (p is null)
        {
            return NotFound();
        }

        _provisioner.ApprovePending(p);
        _logger.LogInformation("Doorman: approved link {Provider}/{Subject} -> {User}", p.ProviderId, p.Subject, p.Username);
        return ApiJson.Result(new { ok = true });
    }

    [HttpPost("Pending/{id}/Deny")]
    public IActionResult Deny([FromRoute] Guid id)
        => DoormanStore.Instance.TakePending(id) is null ? NotFound() : ApiJson.Result(new { ok = true });

    /// <summary>All identity links, with usernames and app password counts.</summary>
    [HttpGet("Links")]
    public IActionResult Links()
        => ApiJson.Result(DoormanStore.Instance.GetLinks().Select(l => new
        {
            l.ProviderId,
            l.Subject,
            l.UserId,
            Username = _userManager.GetUserById(l.UserId)?.Username ?? "(deleted)",
            l.LastUsername,
            l.Created,
            l.LastLogin,
            AppPasswords = DoormanStore.Instance.GetAppPasswords(l.UserId).Count,
        }));

    [HttpDelete("Links")]
    public IActionResult Unlink([FromQuery] string providerId, [FromQuery] string subject)
        => DoormanStore.Instance.RemoveLink(providerId, subject) ? ApiJson.Result(new { ok = true }) : NotFound();

    /// <summary>Revokes every app password of a user.</summary>
    [HttpDelete("AppPasswords/{userId}")]
    public IActionResult RevokeAll([FromRoute] Guid userId)
        => ApiJson.Result(new { revoked = DoormanStore.Instance.RevokeAllAppPasswords(userId) });

    /// <summary>Reads the archived SSO-Auth plugin's config and returns providers to add (not saved).</summary>
    [HttpGet("ImportSso")]
    public IActionResult ImportSso()
    {
        var path = Path.Combine(_paths.PluginConfigurationsPath, "SSO-Auth.xml");
        if (!System.IO.File.Exists(path))
        {
            return ApiJson.Result(new { found = false, providers = Array.Empty<object>() });
        }

        try
        {
            var result = SsoImporter.Import(System.IO.File.ReadAllText(path));
            return ApiJson.Result(new { found = true, result.Providers, result.Links, result.Notes });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Doorman: could not read {Path}", path);
            return ApiJson.Result(new { found = true, error = ex.Message });
        }
    }

    /// <summary>Imports the canonical links from the SSO-Auth config into Doorman's store.</summary>
    [HttpPost("ImportSso/Links")]
    public IActionResult ImportSsoLinks()
    {
        var path = Path.Combine(_paths.PluginConfigurationsPath, "SSO-Auth.xml");
        if (!System.IO.File.Exists(path))
        {
            return NotFound();
        }

        var result = SsoImporter.Import(System.IO.File.ReadAllText(path));
        var added = 0;
        foreach (var l in result.Links)
        {
            if (_userManager.GetUserById(l.UserId) is not null && DoormanStore.Instance.FindLink(l.ProviderId, l.Subject) is null)
            {
                DoormanStore.Instance.AddOrUpdateLink(l);
                added++;
            }
        }

        return ApiJson.Result(new { added });
    }
}
