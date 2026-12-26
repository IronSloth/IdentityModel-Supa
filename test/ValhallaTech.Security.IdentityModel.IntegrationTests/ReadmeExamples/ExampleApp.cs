using System;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ReadmeExamples;

/// <summary>
/// Runs the web app of a readme example in memory. The example hands over its builder and its app between the parts of its
/// region, so the readme shows nothing of this.
/// </summary>
internal sealed class ExampleApp : IAsyncDisposable
{
    private readonly TaskCompletionSource<WebApplication> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task _program = Task.CompletedTask;

    /// <summary>Runs an example until its app has started. An error of the example reaches the caller.</summary>
    /// <param name="program">The example. It calls both <c>Attach</c> methods, and runs until its app is stopped.</param>
    public static async Task<ExampleApp> StartAsync(Func<ExampleApp, Task> program)
    {
        var example = new ExampleApp();
        example._program = program(example);
        await await Task.WhenAny(example._program, example._started.Task);

        return example;
    }

    /// <summary>Makes a scenario at the real time, because the examples use the system clock.</summary>
    public static TokenScenario NewScenario()
    {
        var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow);

        return scenario;
    }

    /// <summary>Makes the app of an example run in memory.</summary>
    public static void Attach(WebApplicationBuilder builder)
    {
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
    }

    /// <summary>Takes the app of the example, and waits for its start.</summary>
    public void Attach(WebApplication app) =>
        app.Lifetime.ApplicationStarted.Register(() => _started.TrySetResult(app));

    /// <summary>Makes a handler that sends every request to this app, whatever its address. The caller disposes it.</summary>
    public async Task<HttpMessageHandler> CreateHandlerAsync() => (await _started.Task).GetTestServer().CreateHandler();

    /// <summary>Sends a GET request, and reads the status and the body of the answer.</summary>
    /// <param name="address">The whole address, as the API sees it.</param>
    /// <param name="change">Changes the request before it is sent.</param>
    public async Task<(int Status, string Body)> GetAsync(string address, Action<HttpContext> change)
    {
        var uri = new Uri(address);
        WebApplication app = await _started.Task;
        HttpContext context = await app.GetTestServer().SendAsync(
            context =>
            {
                context.Request.Method = HttpMethods.Get;
                context.Request.Scheme = uri.Scheme;
                context.Request.Host = new HostString(uri.Authority);
                context.Request.Path = uri.AbsolutePath;
                change(context);
            },
            TestContext.Current.CancellationToken);
        using var reader = new StreamReader(context.Response.Body);

        return (context.Response.StatusCode, await reader.ReadToEndAsync(TestContext.Current.CancellationToken));
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        WebApplication app = await _started.Task;
        app.Lifetime.StopApplication();
        await _program;
    }
}
