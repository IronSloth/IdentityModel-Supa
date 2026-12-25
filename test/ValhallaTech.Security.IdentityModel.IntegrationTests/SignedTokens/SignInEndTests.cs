using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>A sign-in ends when its token does, and ASP.NET Core can read that time.</summary>
public class SignInEndTests
{
    private const long LastPossibleSecond = 253402300799; // The last second of the year 9999.

    /// <summary>The JSON text of each <c>exp</c>, and the end of the sign-in in seconds. {0} stands for 600 seconds from now.</summary>
    private static readonly Dictionary<string, (string Expires, Func<long, long> End)> s_rows = new()
    {
        ["600 seconds from now"] = ("{0}", now => now + 600),
        ["600 seconds from now and a part of a second"] = ("{0}.5", now => now + 600),
        ["600 seconds from now and most of a second"] = ("{0}.9", now => now + 601),
        ["600 seconds from now with an exponent"] = ("{0}0e-1", now => now + 600),
        ["a short number with an exponent"] = ("1.8e9", _ => 1_800_000_000),
        ["the last possible second"] = ("253402300799", _ => LastPossibleSecond),
        ["a part of a second after the last possible one"] = ("253402300799.5", _ => LastPossibleSecond),
        ["one second after the last possible one"] = ("253402300800", _ => LastPossibleSecond),
        ["a very large number with an exponent"] = ("9.2e18", _ => LastPossibleSecond),
        ["the largest whole number"] = ("9223372036854775807", _ => LastPossibleSecond),
    };

    /// <summary>The JSON text of each <c>exp</c> that gives no sign-in. {0} stands for 600 seconds from now.</summary>
    private static readonly Dictionary<string, string> s_refused = new()
    {
        ["a negative number"] = "-1",
        ["a negative number with a fraction"] = "-{0}.5",
        ["a negative number with an exponent"] = "-1.8e9",
        ["the smallest whole number"] = "-9223372036854775808",
        ["a negative number too large for any type"] = "-1e400",
        ["zero with a minus sign"] = "-0.0",
        ["a number that is almost zero"] = "1e-400",
        ["one more than the largest whole number"] = "9223372036854775808",
        ["a whole number with an exponent of 300"] = "1e300",
        ["a number too large for any type"] = "1e400",
    };

    /// <summary>One case per <c>exp</c>.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("The sign-in ends with exp", s_rows.Keys);

    /// <summary>One case per <c>exp</c> that is refused.</summary>
    public static IEnumerable<TheoryDataRow<string>> RefusedRows => TestRows.Once("No sign-in with exp", s_refused.Keys);

    /// <summary>The end is read from <c>exp</c> only, also when another claim has almost the same name.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_EndWithTheToken_When_TokenIsAccepted(string row)
    {
        (string expires, Func<long, long> end) = s_rows[row];
        await using var scenario = new TokenScenario();
        long now = scenario.Clock.GetUtcNow().ToUnixTimeSeconds();

        (int status, DateTimeOffset? actual) = await SignInAsync(scenario, expires);

        status.Should().Be(StatusCodes.Status200OK);
        actual.Should().Be(DateTimeOffset.FromUnixTimeSeconds(end(now)));
    }

    /// <summary>A number that is no possible time to come gives a refused token, and never an error in the app.</summary>
    [Theory]
    [MemberData(nameof(RefusedRows))]
    public async Task Should_RefuseToken_When_ExpIsNoTimeToCome(string row)
    {
        await using var scenario = new TokenScenario();
        (await SignInAsync(scenario, "{0}")).Status.Should().Be(StatusCodes.Status200OK, "the same token with a right exp counts");

        (int status, DateTimeOffset? end) = await SignInAsync(scenario, s_refused[row]);

        status.Should().Be(StatusCodes.Status401Unauthorized);
        end.Should().BeNull();
    }

    /// <summary>
    /// A SignalR connection with <c>CloseOnAuthenticationExpiration</c> closes after its token's end. ASP.NET Core measures that on
    /// the system clock, so this test does too. A connection with a longer token stays open at the same time.
    /// </summary>
    [Fact(DisplayName = "A connection that closes with its sign-in closes after the token's end")]
    public async Task Should_CloseConnection_When_TokenHasEnded()
    {
        await using var scenario = new TokenScenario();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddHouseTokenAuthentication(scenario.Configure);
                services.AddSignalR();
            },
            app => app
                .MapHub<EmptyHub>("/live", options => options.CloseOnAuthenticationExpiration = true)
                .RequireAuthorization());
        var end = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3);
        using WebSocket shorter = await ConnectAsync(app, scenario, end);
        using WebSocket longer = await ConnectAsync(app, scenario, end.AddMinutes(10));
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(20));
        Task longerClosed = WaitForCloseAsync(longer, limit.Token);

        await WaitForCloseAsync(shorter, limit.Token);

        DateTimeOffset.UtcNow.Should().BeOnOrAfter(end);
        longerClosed.IsCompleted.Should().BeFalse();
        await limit.CancelAsync();
        await longerClosed.ContinueWith(_ => { }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    /// <summary>Sends a token with this <c>exp</c> to an API, and reads the status and the end of the sign-in.</summary>
    /// <param name="scenario">The issuer, its key and the clock.</param>
    /// <param name="expires">The JSON text of <c>exp</c>. {0} stands for 600 seconds from now.</param>
    private static async Task<(int Status, DateTimeOffset? End)> SignInAsync(TokenScenario scenario, string expires)
    {
        long now = scenario.Clock.GetUtcNow().ToUnixTimeSeconds();
        DateTimeOffset? end = null;
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
            },
            app => app
                .MapGet("/me", (HttpContext context) =>
                {
                    end = context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Properties?.ExpiresUtc;
                })
                .RequireAuthorization());
        string claims = $$"""
            {"Exp":1,"iss":"{{TokenScenario.Issuer}}","aud":"{{TokenScenario.Audience}}","sub":"user-1",
            "exp":{{string.Format(CultureInfo.InvariantCulture, expires, now + 600)}}}
            """;
        string token = TestToken.Write(
            scenario.GoodToken().Header.ToJsonString(),
            claims,
            data => scenario.K1.Sign(data, scenario.K1.Algorithm));

        (int status, _) = await app.GetAsync("/me", token);

        return (status, end);
    }

    /// <summary>Connects to the hub as a SignalR client does, with the handshake of its JSON protocol.</summary>
    private static async Task<WebSocket> ConnectAsync(WebApplication app, TokenScenario scenario, DateTimeOffset end)
    {
        string token = scenario.GoodToken().WithClaim("exp", end.ToUnixTimeSeconds()).SignedBy(scenario.K1);
        WebSocketClient client = app.GetTestServer().CreateWebSocketClient();
        client.ConfigureRequest = request => request.Headers.Authorization = $"Bearer {token}";

        WebSocket socket = await client.ConnectAsync(new Uri("wss://api.test/live"), TestContext.Current.CancellationToken);
        await socket.SendAsync(
            "{\"protocol\":\"json\",\"version\":1}\u001e"u8.ToArray(),
            WebSocketMessageType.Text,
            endOfMessage: true,
            TestContext.Current.CancellationToken);

        return socket;
    }

    /// <summary>Reads the hub's messages until it closes the connection.</summary>
    private static async Task WaitForCloseAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[1024];
        WebSocketReceiveResult message;
        do
        {
            message = await socket.ReceiveAsync(buffer, cancellationToken);
        }
        while (message.MessageType is not WebSocketMessageType.Close);
    }

    /// <summary>A hub without methods.</summary>
    private sealed class EmptyHub : Hub;
}
