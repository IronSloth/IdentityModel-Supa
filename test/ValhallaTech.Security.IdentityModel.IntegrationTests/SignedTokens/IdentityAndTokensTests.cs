using System;
using System.Security.Claims;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>
/// What the documentation of the one step says about the default scheme in an app with ASP.NET Core Identity, and about the
/// name and the roles of the signed-in user.
/// </summary>
public class IdentityAndTokensTests
{
    /// <summary>
    /// With <c>AddIdentity</c>, its cookie scheme is the default in either order, and an endpoint that names <c>Bearer</c>
    /// takes tokens.
    /// </summary>
    [Theory(DisplayName = "With AddIdentity an endpoint that names Bearer takes tokens")]
    [InlineData(true, Label = "when AddIdentity comes first")]
    [InlineData(false, Label = "when AddIdentity comes last")]
    public async Task Should_TakeTokens_When_EndpointNamesBearerInAnAppWithIdentity(bool isIdentityFirst)
    {
        await using var scenario = new TokenScenario();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Clock);
                if (isIdentityFirst)
                {
                    services.AddIdentity<IdentityUser, IdentityRole>();
                }

                services.AddHouseTokenAuthentication(scenario.Configure);
                if (!isIdentityFirst)
                {
                    services.AddIdentity<IdentityUser, IdentityRole>();
                }
            },
            app => app.MapGet(
                "/me",
                [Authorize(AuthenticationSchemes = "Bearer")] (ClaimsPrincipal user) => user.FindFirst("sub")?.Value));
        AuthenticationScheme? defaultScheme = await app.Services
            .GetRequiredService<IAuthenticationSchemeProvider>()
            .GetDefaultAuthenticateSchemeAsync();

        (int Status, string Body) withToken = await app.GetAsync("/me", scenario.GoodToken().SignedBy(scenario.K1));
        (int Status, string Body) withoutToken = await app.GetAsync("/me", token: null);

        defaultScheme?.Name.Should().Be(IdentityConstants.ApplicationScheme);
        withToken.Should().Be((StatusCodes.Status200OK, TokenScenario.Subject));
        withoutToken.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
    }

    /// <summary>The name and the roles come from the claims with the long .NET names, and not from the short ones.</summary>
    [Theory(DisplayName = "The signed-in user's name and role are read from")]
    [InlineData(ClaimTypes.Name, ClaimTypes.Role, "ann", StatusCodes.Status200OK, Label = "ClaimTypes.Name and ClaimTypes.Role")]
    [InlineData("name", "role", "", StatusCodes.Status403Forbidden, Label = "no claim when they are name and role")]
    [InlineData("name", "roles", "", StatusCodes.Status403Forbidden, Label = "no claim when they are name and roles")]
    public async Task Should_ReadNameAndRole_When_ClaimsHaveTheLongNames(
        string nameClaim,
        string roleClaim,
        string expectedName,
        int expectedStatus)
    {
        await using var scenario = new TokenScenario();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
            },
            app =>
            {
                app.MapGet("/name", (ClaimsPrincipal user) => user.Identity?.Name ?? string.Empty).RequireAuthorization();
                app.MapGet("/admin", [Authorize(Roles = "admin")] () => { });
                app.MapGet("/claim", () => { }).RequireAuthorization(policy => policy.RequireClaim(roleClaim, "admin"));
            });
        string token = scenario.GoodToken()
            .WithClaim(nameClaim, "ann")
            .WithClaim(roleClaim, "admin")
            .SignedBy(scenario.K1);

        (int Status, string Body) name = await app.GetAsync("/name", token);
        (int status, _) = await app.GetAsync("/admin", token);
        (int claimStatus, _) = await app.GetAsync("/claim", token);

        name.Should().Be((StatusCodes.Status200OK, expectedName));
        status.Should().Be(expectedStatus);
        claimStatus.Should().Be(StatusCodes.Status200OK);
    }
}
