using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>What the test API did with one request.</summary>
/// <param name="Status">The status code.</param>
/// <param name="Body">The whole body.</param>
/// <param name="EndpointRuns">How often the endpoint's code ran.</param>
internal sealed record ApiAnswer(int Status, string Body, int EndpointRuns)
{
    /// <summary>The answer to a good token of <see cref="TokenScenario.Subject"/>.</summary>
    public static ApiAnswer Accepted { get; } = new(StatusCodes.Status200OK, TokenScenario.Subject, 1);

    /// <summary>The answer to every refused request: no claim, and the endpoint did not run.</summary>
    public static ApiAnswer Refused { get; } = new(StatusCodes.Status401Unauthorized, string.Empty, 0);
}

/// <summary>
/// The test API, in memory. <c>GET /me</c> needs sign-in and returns the token's <c>sub</c>. Its only setup is the one step.
/// </summary>
internal sealed class TestApi : IAsyncDisposable
{
    private readonly WebApplication _app;
    private int _endpointRuns;

    private TestApi(WebApplication app)
    {
        _app = app;
        app.MapGet("/me", ReadSubject).RequireAuthorization();
    }

    /// <summary>Starts the API. An error in the setup or at startup reaches the caller.</summary>
    /// <param name="configure">The settings of the one step.</param>
    /// <param name="clock">The app's clock, or null for an app that registers none.</param>
    /// <param name="afterSetup">Code of the app that runs after the one step, or null.</param>
    /// <param name="cancellationToken">Cancels the start.</param>
    public static async Task<TestApi> StartAsync(
        Action<TokenAuthenticationOptions> configure,
        TimeProvider? clock,
        Action<IServiceCollection>? afterSetup,
        CancellationToken cancellationToken)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        if (clock is not null)
        {
            builder.Services.AddSingleton(clock);
        }

        builder.Services.AddHouseTokenAuthentication(configure);
        afterSetup?.Invoke(builder.Services);

        WebApplication app = builder.Build();
        try
        {
            var api = new TestApi(app);
            await app.StartAsync(cancellationToken);

            return api;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    /// <summary>
    /// Sends <c>GET https://api.test/me</c>. The header values reach the API exactly as given, also when an HTTP client
    /// would not send them. Send one request at a time.
    /// </summary>
    /// <param name="authorization">The <c>Authorization</c> headers. Empty means none.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<ApiAnswer> GetMeAsync(StringValues authorization, CancellationToken cancellationToken)
    {
        int runsBefore = Volatile.Read(ref _endpointRuns);

        HttpContext context = await _app.GetTestServer().SendAsync(
            context =>
            {
                context.Request.Method = HttpMethods.Get;
                context.Request.Scheme = "https";
                context.Request.Host = new HostString("api.test");
                context.Request.Path = "/me";
                context.Request.Headers.Authorization = authorization;
            },
            cancellationToken);
        using var reader = new StreamReader(context.Response.Body);
        string body = await reader.ReadToEndAsync(cancellationToken);

        return new ApiAnswer(context.Response.StatusCode, body, Volatile.Read(ref _endpointRuns) - runsBefore);
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private string? ReadSubject(HttpContext context)
    {
        Interlocked.Increment(ref _endpointRuns);

        return context.User.FindFirst("sub")?.Value;
    }
}
