using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Starts an in-memory ASP.NET Core app that serves the Razor Pages of this project.</summary>
internal static class RazorPageHost
{
    /// <summary>Starts the app. The caller disposes it, and gets a client from <c>GetTestClient()</c>.</summary>
    /// <param name="cancellationToken">Stops the start.</param>
    /// <param name="configureServices">Adds the services a test needs. Null adds none.</param>
    public static async Task<WebApplication> StartAsync(
        CancellationToken cancellationToken,
        Action<IServiceCollection>? configureServices = null)
    {
        // The application name tells ASP.NET Core which assembly holds the pages.
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(
            new WebApplicationOptions { ApplicationName = typeof(RazorPageHost).Assembly.GetName().Name });
        builder.WebHost.UseTestServer();
        builder.Services.AddRazorPages();
        configureServices?.Invoke(builder.Services);

        WebApplication app = builder.Build();
        try
        {
            app.MapRazorPages();
            await app.StartAsync(cancellationToken);
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }

        return app;
    }
}
