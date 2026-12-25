using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: dpop-shared-record
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.AspNetCore.HttpOverrides;
using StackExchange.Redis;
using ValhallaTech.Security.IdentityModel.AspNetCore;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>dpop-shared-record</c>.</summary>
[Trait("AC", "AC-60")]
public class DPoPSharedRecordTests
{
    private const string Proxy = "10.0.0.5";

    private static readonly string[] s_args =
    [
        $"--Tokens:Issuer={TokenScenario.Issuer}",
        $"--Tokens:Audience={TokenScenario.Audience}",
        $"--Proxy:Address={Proxy}",

        // Nothing listens there. The mocked database takes the place of the one behind this connection.
        "--ConnectionStrings:Valkey=127.0.0.1:1,abortConnect=false,connectRetry=0,connectTimeout=100",
    ];

    /// <summary>
    /// Two copies of the example's API behind a proxy accept a proof once between them, and keep it as long as the library
    /// says. An endpoint that asks for nothing needs a good token too.
    /// </summary>
    [Fact(DisplayName = "AC-60 readme example dpop-shared-record: two copies behind a proxy accept a proof once")]
    public async Task Should_AcceptAProofOnce_When_TwoCopiesShareTheRecord()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        var caller = new DPoPCaller(scenario);
        Mock<IDatabase> valkey = CreateValkey();
        Task Run(ExampleApp example) => RunAsync(s_args, example, scenario.Issuers, valkey.Object);
        await using ExampleApp copy1 = await ExampleApp.StartAsync(Run);
        await using ExampleApp copy2 = await ExampleApp.StartAsync(Run);
        DPoPRequest request = NewRequest(caller);

        (int Status, string Body) first = await SendAsync(copy1, request, Proxy);
        (int Status, string Body) second = await SendAsync(copy2, request, Proxy);
        (int Status, string Body) notFromTheProxy = await SendAsync(copy1, NewRequest(caller), "10.0.0.6");
        (int Status, string Body) plainWithToken = await SendAsync(copy1, NewRequest(caller, "plain"), Proxy, "plain");
        (int Status, string Body) plainWithoutToken = await copy1.GetAsync("https://orders.example.com/plain", _ => { });

        first.Should().Be((StatusCodes.Status200OK, TokenScenario.Subject));
        second.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        notFromTheProxy.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        plainWithToken.Should().Be((StatusCodes.Status200OK, "plain"));
        plainWithoutToken.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        valkey.Verify(
            database => database.StringSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                new Expiration(TimeSpan.FromSeconds(180)),
                ValueCondition.NotExists,
                CommandFlags.None),
            Times.Exactly(3));
        valkey.VerifyNoOtherCalls();
    }

    /// <summary>Makes a database that adds a key only when it is absent.</summary>
    private static Mock<IDatabase> CreateValkey()
    {
        var keys = new ConcurrentDictionary<string, bool>();
        var valkey = new Mock<IDatabase>();
        valkey
            .Setup(database => database.StringSetAsync(
                It.IsAny<RedisKey>(),
                It.IsAny<RedisValue>(),
                It.IsAny<Expiration>(),
                It.IsAny<ValueCondition>(),
                It.IsAny<CommandFlags>()))
            .ReturnsAsync((RedisKey key, RedisValue _, Expiration _, ValueCondition _, CommandFlags _) =>
                keys.TryAdd(key.ToString(), true));

        return valkey;
    }

    private static DPoPRequest NewRequest(DPoPCaller caller, string path = "me") =>
        caller.RequestWith(caller.BoundToken(), proof => proof.WithClaim("htu", $"https://orders.example.com/{path}"));

    /// <summary>Sends a request as a proxy does that ended TLS: over HTTP, with the caller's scheme in a header.</summary>
    private static Task<(int Status, string Body)> SendAsync(
        ExampleApp api,
        DPoPRequest request,
        string sender,
        string path = "me") =>
        api.GetAsync($"http://orders.example.com/{path}", context =>
        {
            context.Connection.RemoteIpAddress = IPAddress.Parse(sender);
            context.Request.Headers["X-Forwarded-Proto"] = "https";
            context.Request.Headers.Authorization = request.Authorization;
            context.Request.Headers["DPoP"] = request.Proofs;
        });

    private static async Task RunAsync(string[] args, ExampleApp example, TestIssuers issuers, IDatabase database)
    {
        #region example: dpop-shared-record
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        #endregion
        ExampleApp.Attach(builder);
        #region example: dpop-shared-record
        string Setting(string name) => builder.Configuration[name]
            ?? throw new InvalidOperationException($"The setting {name} is missing.");

        // A proof names the host that the caller used, so the API answers to its own names only.
        builder.Services.Configure<HostFilteringOptions>(options => options.AllowedHosts = ["orders.example.com"]);

        // This proxy ends TLS, passes the Host header on, and sets X-Forwarded-Proto to the caller's scheme.
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedProto;
            options.KnownProxies.Add(IPAddress.Parse(Setting("Proxy:Address")));
        });

        // One connection for the life of the app. In Valkey, set maxmemory-policy noeviction, appendonly yes and
        // appendfsync always, so that it keeps every used proof, even when it restarts.
        await using ConnectionMultiplexer valkey =
            await ConnectionMultiplexer.ConnectAsync(Setting("ConnectionStrings:Valkey"));
        builder.Services.AddSingleton<IDatabase>(valkey.GetDatabase());
        #endregion
        builder.Services.AddSingleton(database);
        #region example: dpop-shared-record

        builder.Services.AddHouseTokenAuthentication(options =>
        {
            options.Issuer = Setting("Tokens:Issuer");
            options.Audience = Setting("Tokens:Audience");
            options.DPoP = new DPoPOptions
            {
                SharedProofRecord = services => new ValkeyProofRecord(services.GetRequiredService<IDatabase>()),
            };
            #endregion
            options.BackchannelHttpHandler = issuers;
            #region example: dpop-shared-record
        });

        // Every endpoint needs a good token, unless it says AllowAnonymous().
        builder.Services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        WebApplication app = builder.Build();

        // Keep this order: authentication needs the scheme that UseForwardedHeaders sets.
        app.UseForwardedHeaders();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
        #endregion
        app.MapGet("/plain", () => "plain");
        example.Attach(app);
        #region example: dpop-shared-record
        await app.RunAsync();

        #endregion
    }
}

#region example: dpop-shared-record
internal sealed class ValkeyProofRecord(IDatabase valkey) : IDPoPProofRecord
{
    // One SET command looks and adds in one atomic step. It answers false for a proof that was used before.
    public async ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct) =>
        await valkey
            .StringSetAsync($"dpop-proof:{proofId}", "used", keepFor, ValueCondition.NotExists)
            .WaitAsync(ct);
}
#endregion
