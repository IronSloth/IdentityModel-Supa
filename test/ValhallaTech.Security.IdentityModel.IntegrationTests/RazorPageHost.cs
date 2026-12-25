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
    public static async Task<WebApplication> StartAsync(CancellationToken cancellationToken)
    {
        // The application name tells ASP.NET Core which assembly holds the pages.
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(
            new WebApplicationOptions { ApplicationName = typeof(RazorPageHost).Assembly.GetName().Name });
        builder.WebHost.UseTestServer();
        builder.Services.AddRazorPages();

        WebApplication app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync(cancellationToken);

        return app;
    }
}
