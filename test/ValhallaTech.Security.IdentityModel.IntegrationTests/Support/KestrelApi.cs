using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// A DPoP test API on a real Kestrel server, over plain HTTP. Requests go out as text, so the server gets every target and
/// every header exactly as a test writes it.
/// </summary>
internal sealed class KestrelApi : IAsyncDisposable
{
    private readonly WebApplication _app;

    private KestrelApi(WebApplication app) => _app = app;

    /// <summary>The address of the server, without a slash at its end.</summary>
    public string Address => _app.Urls.Single();

    /// <summary>Starts the API with the settings of a scenario.</summary>
    /// <param name="scenario">The issuer and the clock.</param>
    /// <param name="pipeline">Adds the app's middleware. By default, every address needs sign-in.</param>
    public static async Task<KestrelApi> StartAsync(TokenScenario scenario, Action<WebApplication>? pipeline = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<TimeProvider>(scenario.Clock);
        builder.Services.AddHouseTokenAuthentication(options =>
        {
            scenario.Configure(options);
            options.DPoP = new DPoPOptions { RunsAsOneCopy = true };
        });
        WebApplication app = builder.Build();
        try
        {
            (pipeline ?? AddSignIn)(app);
            await app.StartAsync(TestContext.Current.CancellationToken);

            return new KestrelApi(app);
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    /// <summary>Makes every address of the app need sign-in.</summary>
    public static void AddSignIn(IApplicationBuilder app) => app.UseAuthentication().Run(AnswerAsync);

    /// <summary>Asserts whether the API accepts a request with a new good token and a new proof.</summary>
    /// <param name="caller">The caller.</param>
    /// <param name="target">The target in the first line of the request.</param>
    /// <param name="address">The address that the proof names.</param>
    /// <param name="isAccepted">Whether the answer must be 200. Otherwise it must be 401.</param>
    /// <param name="method">The method of the request, which the proof names too.</param>
    /// <param name="host">The <c>Host</c> header.</param>
    /// <param name="header">One more header, or null.</param>
    public async Task ShouldAnswerAsync(
        DPoPCaller caller,
        string target,
        string address,
        bool isAccepted,
        string method = "GET",
        string host = "api.test",
        string? header = null)
    {
        DPoPRequest request = caller.RequestWith(
            caller.BoundToken(),
            proof => proof.WithClaim("htu", address).WithClaim("htm", method));
        string[] lines =
        [
            $"{method} {target} HTTP/1.1",
            $"Host: {host}",
            $"Authorization: {request.Authorization}",
            $"DPoP: {request.Proofs}",
            "Connection: close",
            .. header is null ? Array.Empty<string>() : [header],
            string.Empty,
            string.Empty,
        ];

        (int status, string body) = await SendAsync(string.Join("\r\n", lines));

        (status, body).Should().Be(
            isAccepted ? (StatusCodes.Status200OK, TokenScenario.Subject) : (StatusCodes.Status401Unauthorized, string.Empty),
            "{0} was sent to {1} with a proof for {2}",
            target,
            host,
            address);
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _app.DisposeAsync();

    /// <summary>Answers with the token's <c>sub</c>, or as the scheme says when nobody is signed in.</summary>
    public static async Task AnswerAsync(HttpContext context)
    {
        if (context.User.FindFirst("sub")?.Value is not { } subject)
        {
            await context.ChallengeAsync();
            return;
        }

        context.Response.ContentLength = subject.Length;
        await context.Response.WriteAsync(subject, context.RequestAborted);
    }

    /// <summary>Sends the text of a request, and reads the status and the body of the answer.</summary>
    private async Task<(int Status, string Body)> SendAsync(string request)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", new Uri(Address).Port, cancellationToken);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), cancellationToken);
        using var reader = new StreamReader(stream, Encoding.ASCII);
        string answer = await reader.ReadToEndAsync(cancellationToken);
        string[] headAndBody = answer.Split("\r\n\r\n", 2);

        return (int.Parse(headAndBody[0].Split(' ')[1], CultureInfo.InvariantCulture), headAndBody[1]);
    }
}
