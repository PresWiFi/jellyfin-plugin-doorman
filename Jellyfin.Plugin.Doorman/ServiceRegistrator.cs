using Jellyfin.Plugin.Doorman.Auth;
using Jellyfin.Plugin.Doorman.Oidc;
using Jellyfin.Plugin.Doorman.Services;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Plugins;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace Jellyfin.Plugin.Doorman;

/// <summary>
/// Registers Doorman's services with Jellyfin's container.
/// </summary>
public class ServiceRegistrator : IPluginServiceRegistrator
{
    public void RegisterServices(IServiceCollection serviceCollection, IServerApplicationHost applicationHost)
    {
        serviceCollection.AddHttpClient("Doorman", c =>
        {
            c.Timeout = System.TimeSpan.FromSeconds(15);
            c.DefaultRequestHeaders.UserAgent.ParseAdd("Jellyfin-Doorman/" + typeof(Plugin).Assembly.GetName().Version);
        });
        // Jellyfin 12 collects authentication providers from the container, not by scanning plugin assemblies.
        serviceCollection.AddSingleton<IAuthenticationProvider, DoormanAuthenticationProvider>();
        serviceCollection.AddSingleton<OidcClient>();
        serviceCollection.AddSingleton<StateCache>();
        serviceCollection.AddSingleton<UserProvisioner>();
        serviceCollection.AddHostedService<LoginPageInjector>();
        // Buttons are added per request, so native apps that show the disclaimer as text never see the HTML.
        serviceCollection.Configure<MvcOptions>(o => o.Filters.Add(new BrandingFilter()));
    }
}
