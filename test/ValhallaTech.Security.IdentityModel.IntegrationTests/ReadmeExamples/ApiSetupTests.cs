using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: api-setup
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using ValhallaTech.Security.IdentityModel.AspNetCore;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>api-setup</c>.</summary>
[Trait("AC", "AC-60")]
public class ApiSetupTests
{
    /// <summary>
    /// The API of the example answers a caller with a good token, and refuses one without a token, even at an endpoint that
    /// asks for nothing.
    /// </summary>
    [Fact(DisplayName = "AC-60 readme example api-setup: accepts a good token and refuses a request without one")]
    public async Task Should_AnswerOnlyWithAGoodToken_When_TheExampleRuns()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        string token = scenario.GoodToken().SignedBy(scenario.K1);
        string[] args = [$"--Tokens:Issuer={TokenScenario.Issuer}", $"--Tokens:Audience={TokenScenario.Audience}"];
        await using ExampleApp api = await ExampleApp.StartAsync(example => RunAsync(args, example, scenario.Issuers));

        (int Status, string Body) withToken = await SendAsync(api, "me", token);
        (int Status, string Body) withoutToken = await SendAsync(api, "me", null);
        (int Status, string Body) plainWithToken = await SendAsync(api, "plain", token);
        (int Status, string Body) plainWithoutToken = await SendAsync(api, "plain", null);

        withToken.Should().Be((StatusCodes.Status200OK, TokenScenario.Subject));
        withoutToken.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        plainWithToken.Should().Be((StatusCodes.Status200OK, "plain"));
        plainWithoutToken.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    private static Task<(int Status, string Body)> SendAsync(ExampleApp api, string path, string? token) =>
        api.GetAsync($"https://orders.example.com/{path}", context =>
        {
            if (token is not null)
            {
                context.Request.Headers.Authorization = $"Bearer {token}";
            }
        });

    private static async Task RunAsync(string[] args, ExampleApp example, TestIssuers issuers)
    {
        #region example: api-setup
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        #endregion
        ExampleApp.Attach(builder);
        #region example: api-setup
        builder.Services.AddHouseTokenAuthentication(options =>
        {
            options.Issuer = builder.Configuration["Tokens:Issuer"];
            options.Audience = builder.Configuration["Tokens:Audience"];
            #endregion
            options.BackchannelHttpHandler = issuers;
            #region example: api-setup
        });

        // Every endpoint needs a good token, unless it says AllowAnonymous().
        builder.Services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        WebApplication app = builder.Build();
        app.MapGet("/me", (ClaimsPrincipal user) => user.FindFirst("sub")?.Value).RequireAuthorization();
        #endregion
        app.MapGet("/plain", () => "plain");
        example.Attach(app);
        #region example: api-setup
        await app.RunAsync();
        #endregion
    }
}
