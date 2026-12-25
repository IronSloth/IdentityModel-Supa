using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: dpop-one-copy
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HostFiltering;
using ValhallaTech.Security.IdentityModel.AspNetCore;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>dpop-one-copy</c>.</summary>
[Trait("AC", "AC-60")]
public class DPoPOneCopyTests
{
    /// <summary>
    /// The API of the example accepts a proof once, and answers to its own host name only. An endpoint that asks for nothing
    /// needs a good token too.
    /// </summary>
    [Fact(DisplayName = "AC-60 readme example dpop-one-copy: accepts a proof once and only for its own host")]
    public async Task Should_AcceptAProofOnce_When_TheExampleRuns()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        var caller = new DPoPCaller(scenario);
        string[] args = [$"--Tokens:Issuer={TokenScenario.Issuer}", $"--Tokens:Audience={TokenScenario.Audience}"];
        await using ExampleApp api = await ExampleApp.StartAsync(example => RunAsync(args, example, scenario.Issuers));
        DPoPRequest request = NewRequest(caller, "orders.example.com");

        (int Status, string Body) first = await SendAsync(api, "orders.example.com", request);
        (int Status, string Body) second = await SendAsync(api, "orders.example.com", request);
        (int otherHostStatus, string _) = await SendAsync(api, "other.example.com", NewRequest(caller, "other.example.com"));
        (int Status, string Body) plainWithToken = await SendAsync(
            api,
            "orders.example.com",
            NewRequest(caller, "orders.example.com", "plain"),
            "plain");
        (int Status, string Body) plainWithoutToken = await api.GetAsync("https://orders.example.com/plain", _ => { });

        first.Should().Be((StatusCodes.Status200OK, TokenScenario.Subject));
        second.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        otherHostStatus.Should().Be(StatusCodes.Status400BadRequest);
        plainWithToken.Should().Be((StatusCodes.Status200OK, "plain"));
        plainWithoutToken.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    private static DPoPRequest NewRequest(DPoPCaller caller, string host, string path = "me") =>
        caller.RequestWith(caller.BoundToken(), proof => proof.WithClaim("htu", $"https://{host}/{path}"));

    private static Task<(int Status, string Body)> SendAsync(
        ExampleApp api,
        string host,
        DPoPRequest request,
        string path = "me") =>
        api.GetAsync($"https://{host}/{path}", context =>
        {
            context.Request.Headers.Authorization = request.Authorization;
            context.Request.Headers["DPoP"] = request.Proofs;
        });

    private static async Task RunAsync(string[] args, ExampleApp example, TestIssuers issuers)
    {
        #region example: dpop-one-copy
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        #endregion
        ExampleApp.Attach(builder);
        #region example: dpop-one-copy

        // A proof names the host that the caller used, so the API answers to its own names only.
        builder.Services.Configure<HostFilteringOptions>(options => options.AllowedHosts = ["orders.example.com"]);

        builder.Services.AddHouseTokenAuthentication(options =>
        {
            options.Issuer = builder.Configuration["Tokens:Issuer"];
            options.Audience = builder.Configuration["Tokens:Audience"];

            // Only for an API that never runs as two copies, not even while a new version replaces the old one.
            options.DPoP = new DPoPOptions { RunsAsOneCopy = true };
            #endregion
            options.BackchannelHttpHandler = issuers;
            #region example: dpop-one-copy
        });

        // Every endpoint needs a good token, unless it says AllowAnonymous().
        builder.Services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        WebApplication app = builder.Build();
        app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
        #endregion
        app.MapGet("/plain", () => "plain");
        example.Attach(app);
        #region example: dpop-one-copy
        await app.RunAsync();
        #endregion
    }
}
