using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>What a caller sends to the DPoP test API. The API gets every value exactly as it is here.</summary>
/// <param name="Authorization">The <c>Authorization</c> headers. Empty means none.</param>
/// <param name="Proofs">The <c>DPoP</c> headers. Empty means none.</param>
internal sealed record DPoPRequest(StringValues Authorization, StringValues Proofs)
{
    /// <summary>The method.</summary>
    public string Method { get; init; } = HttpMethods.Get;

    /// <summary>The query, with its question mark, or empty text.</summary>
    public string Query { get; init; } = string.Empty;
}

/// <summary>What the DPoP test API did with one request.</summary>
/// <param name="Status">The status code.</param>
/// <param name="Challenge">The <c>WWW-Authenticate</c> headers, or empty text.</param>
/// <param name="Body">The whole body.</param>
/// <param name="EndpointRuns">How often the endpoint's code ran.</param>
internal sealed record DPoPAnswer(int Status, string Challenge, string Body, int EndpointRuns)
{
    /// <summary>The answer to a good request of <see cref="TokenScenario.Subject"/>.</summary>
    public static DPoPAnswer Accepted { get; } = new(StatusCodes.Status200OK, string.Empty, TokenScenario.Subject, 1);

    /// <summary>The answer when the token is wrong, or names another key than the proof's.</summary>
    public static DPoPAnswer TokenRefused { get; } = Refused("DPoP error=\"invalid_token\", algs=\"ES384\"");

    /// <summary>The answer when the proof is wrong, missing or used before.</summary>
    public static DPoPAnswer ProofRefused { get; } = Refused("DPoP error=\"invalid_dpop_proof\", algs=\"ES384\"");

    /// <summary>A refusal: status 401, no claim, and the endpoint did not run.</summary>
    public static DPoPAnswer Refused(string challenge) =>
        new(StatusCodes.Status401Unauthorized, challenge, string.Empty, 0);
}

/// <summary>
/// The DPoP test API, in memory. <c>GET /me</c> and <c>POST /me</c> need sign-in and return the token's <c>sub</c>. Its only
/// setup is the one step, with DPoP turned on.
/// </summary>
internal sealed class DPoPApi : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly Counter _endpointRuns;

    private DPoPApi(WebApplication app, Counter endpointRuns)
    {
        _app = app;
        _endpointRuns = endpointRuns;
    }

    /// <summary>Starts the API with the settings of a scenario and one shared record.</summary>
    /// <param name="scenario">The issuer and the clock.</param>
    /// <param name="record">The shared record, or null for a new one that uses the scenario's clock.</param>
    /// <param name="configure">Changes the settings, or null.</param>
    public static Task<DPoPApi> StartAsync(
        TokenScenario scenario,
        IDPoPProofRecord? record = null,
        Action<TokenAuthenticationOptions>? configure = null)
    {
        IDPoPProofRecord shared = record ?? new SharedRecord(scenario.Clock);

        return StartWithAsync(scenario, new DPoPOptions { SharedProofRecord = _ => shared }, configure);
    }

    /// <summary>Starts the API with any DPoP settings. An error at startup reaches the caller.</summary>
    /// <param name="scenario">The issuer and the clock.</param>
    /// <param name="dpop">The DPoP settings. Null leaves DPoP off.</param>
    /// <param name="configure">Changes the other settings, or null.</param>
    /// <param name="addServices">Adds services to the app, or null.</param>
    /// <param name="hasRealClock">Whether the API uses the system clock and not the scenario's.</param>
    public static async Task<DPoPApi> StartWithAsync(
        TokenScenario scenario,
        DPoPOptions? dpop,
        Action<TokenAuthenticationOptions>? configure = null,
        Action<IServiceCollection>? addServices = null,
        bool hasRealClock = false)
    {
        var endpointRuns = new Counter();
        string? ReadSubject(HttpContext context)
        {
            endpointRuns.Add();

            return context.User.FindFirst("sub")?.Value;
        }

        WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton(hasRealClock ? TimeProvider.System : scenario.Clock);
                services.AddHouseTokenAuthentication(options =>
                {
                    scenario.Configure(options);
                    options.DPoP = dpop;
                    configure?.Invoke(options);
                });
                addServices?.Invoke(services);
            },
            app =>
            {
                app.MapGet("/me", ReadSubject).RequireAuthorization();
                app.MapPost("/me", ReadSubject).RequireAuthorization();
            });

        return new DPoPApi(app, endpointRuns);
    }

    /// <summary>Makes a handler that sends an HTTP client's requests to the API. The caller disposes it.</summary>
    public HttpMessageHandler CreateHandler() => _app.GetTestServer().CreateHandler();

    /// <summary>Sends a request to <c>https://api.test/me</c>. Send one at a time.</summary>
    public async Task<DPoPAnswer> SendAsync(DPoPRequest request)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        int runsBefore = _endpointRuns.Value;

        HttpContext context = await _app.GetTestServer().SendAsync(
            context =>
            {
                context.Request.Method = request.Method;
                context.Request.Scheme = "https";
                context.Request.Host = new HostString("api.test");
                context.Request.Path = "/me";
                context.Request.QueryString = new QueryString(request.Query);
                context.Request.Headers.Authorization = request.Authorization;
                context.Request.Headers["DPoP"] = request.Proofs;
            },
            cancellationToken);
        using var reader = new StreamReader(context.Response.Body);
        string body = await reader.ReadToEndAsync(cancellationToken);

        return new DPoPAnswer(
            context.Response.StatusCode,
            context.Response.Headers.WWWAuthenticate.ToString(),
            body,
            _endpointRuns.Value - runsBefore);
    }

    /// <summary>Asserts the whole answer to a request.</summary>
    /// <param name="request">The request.</param>
    /// <param name="expected">The answer.</param>
    /// <param name="what">What the request is, for the message of a failure.</param>
    public async Task ShouldAnswerAsync(DPoPRequest request, DPoPAnswer expected, string what)
    {
        DPoPAnswer answer = await SendAsync(request);

        answer.Should().Be(expected, "this was sent: {0}", what);
    }

    /// <summary>Asserts that a new good request is accepted, which shows that the setup works.</summary>
    public Task ShouldAcceptGoodRequestAsync(DPoPCaller caller) =>
        ShouldAnswerAsync(caller.GoodRequest(), DPoPAnswer.Accepted, "a good request as the control");

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _app.DisposeAsync();

    /// <summary>A number that several threads can count up.</summary>
    private sealed class Counter
    {
        private int _value;

        public int Value => Volatile.Read(ref _value);

        public void Add() => Interlocked.Increment(ref _value);
    }
}
