using System;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>Starts an app with a test's own services and endpoints, in memory, and sends requests to it.</summary>
internal static class AppHost
{
    /// <summary>Starts the app. The caller disposes it.</summary>
    /// <param name="addServices">Adds the app's services, with the one step among them.</param>
    /// <param name="map">Adds the app's endpoints.</param>
    public static async Task<WebApplication> StartAsync(Action<IServiceCollection> addServices, Action<WebApplication> map)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        addServices(builder.Services);
        WebApplication app = builder.Build();
        try
        {
            map(app);
            await app.StartAsync(TestContext.Current.CancellationToken);
            return app;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    /// <summary>Sends a GET request, with a token or without one, and reads the status and the body.</summary>
    public static async Task<(int Status, string Body)> GetAsync(this WebApplication app, string path, string? token)
    {
        HttpContext context = await app.GetTestServer().SendAsync(
            request =>
            {
                request.Request.Method = HttpMethods.Get;
                request.Request.Path = path;
                if (token is not null)
                {
                    request.Request.Headers.Authorization = $"Bearer {token}";
                }
            },
            TestContext.Current.CancellationToken);
        using var reader = new StreamReader(context.Response.Body);

        return (context.Response.StatusCode, await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
    }
}
