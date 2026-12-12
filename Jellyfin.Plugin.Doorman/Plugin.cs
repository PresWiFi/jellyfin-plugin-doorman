using System;
using System.Collections.Generic;
using System.Globalization;
using Jellyfin.Plugin.Doorman.Configuration;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Plugins;
using MediaBrowser.Model.Plugins;
using MediaBrowser.Model.Serialization;

namespace Jellyfin.Plugin.Doorman;

/// <summary>
/// Doorman: OpenID Connect sign-in and device sign-in for Jellyfin.
/// </summary>
public class Plugin : BasePlugin<PluginConfiguration>, IHasWebPages
{
    public Plugin(IApplicationPaths applicationPaths, IXmlSerializer xmlSerializer)
        : base(applicationPaths, xmlSerializer)
    {
        Instance = this;
    }

    public static Plugin? Instance { get; private set; }

    public override string Name => "Doorman";

    public override Guid Id => Guid.Parse("5b1c3f0e-6d2a-4c8e-9f47-2a7d0e9b81c4");

    public override string Description => "Sign in with OpenID Connect, and sign in TV apps from another device.";

    public IEnumerable<PluginPageInfo> GetPages()
    {
        var ns = GetType().Namespace;
        return new[]
        {
            new PluginPageInfo
            {
                Name = Name,
                DisplayName = "Doorman",
                EmbeddedResourcePath = string.Format(CultureInfo.InvariantCulture, "{0}.Web.config.html", ns),
                EnableInMainMenu = true,
                MenuSection = "server",
                MenuIcon = "vpn_key"
            }
        };
    }
}
