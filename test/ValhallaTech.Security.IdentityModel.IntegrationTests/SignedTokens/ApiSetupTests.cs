using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>
/// AC-15: one step gives the full rules, and a missing setting stops the app. E-13: the one step is called once, and a
/// request has one <c>Authorization</c> header.
/// </summary>
public class ApiSetupTests
{
    /// <summary>The settings of each row, and the word in its error.</summary>
    private static readonly Dictionary<string, (string? Issuer, string? Audience, string Word)> s_missingRows = new()
    {
        ["a missing issuer stops the start"] = (null, TokenScenario.Audience, "issuer"),
        ["an empty issuer stops the start"] = (string.Empty, TokenScenario.Audience, "issuer"),
        ["a missing audience stops the start"] = (TokenScenario.Issuer, null, "audience"),
        ["a blank audience stops the start"] = (TokenScenario.Issuer, " ", "audience"),
    };

    /// <summary>One case per missing setting and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> MissingRows =>
        TestRows.ForBothRoutes("AC-15", s_missingRows.Keys);

    /// <summary>With only the one step, and the system clock, the API accepts the good token and nothing without one.</summary>
    [Fact(DisplayName = "AC-15: issuer and audience are enough (API)")]
    [Trait("AC", "AC-15")]
    public async Task Should_StartAndCheckTokens_When_TheApiSetsIssuerAndAudience()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow);
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            clock: null,
            afterSetup: null,
            cancellationToken);

        ApiAnswer withToken = await api.GetMeAsync(MakeHeader(scenario), cancellationToken);
        ApiAnswer withoutToken = await api.GetMeAsync(StringValues.Empty, cancellationToken);

        withToken.Should().Be(ApiAnswer.Accepted);
        withoutToken.Should().Be(ApiAnswer.Refused);
    }

    /// <summary>In direct use, the same two settings and the system clock are enough too.</summary>
    [Fact(DisplayName = "AC-15: issuer and audience are enough (direct use)")]
    [Trait("AC", "AC-15")]
    public async Task Should_CheckTokens_When_DirectUseSetsIssuerAndAudience()
    {
        await using var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow);
        await using TokenChecker checker = await TokenChecker.StartAsync(Route.Direct, scenario.Configure, clock: null);

        await checker.ShouldAcceptAsync(scenario.GoodToken().SignedBy(scenario.K1), "the good token");
    }

    /// <summary>The app does not start, and the validator is not built, without a setting. The error names it.</summary>
    [Theory]
    [MemberData(nameof(MissingRows))]
    [Trait("AC", "AC-15")]
    public async Task Should_ThrowNamingTheSetting_When_IssuerOrAudienceIsMissing(string row, Route route)
    {
        (string? issuer, string? audience, string word) = s_missingRows[row];
        await using var scenario = new TokenScenario();

        Func<Task> act = async () =>
        {
            await using TokenChecker checker = await TokenChecker.StartAsync(
                route,
                options =>
                {
                    scenario.Configure(options);
                    options.Issuer = issuer;
                    options.Audience = audience;
                },
                scenario.Clock);
        };

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().ContainEquivalentOf(word);
    }

    /// <summary>Two headers are refused, even when each holds the good token.</summary>
    [Fact(DisplayName = "E-13: refuses two Authorization headers")]
    [Trait("AC", "E-13")]
    public async Task Should_RefuseTheRequest_When_ItHasTwoAuthorizationHeaders()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            scenario.Clock,
            afterSetup: null,
            cancellationToken);
        string header = MakeHeader(scenario);

        ApiAnswer one = await api.GetMeAsync(header, cancellationToken);
        ApiAnswer two = await api.GetMeAsync(new StringValues([header, header]), cancellationToken);

        one.Should().Be(ApiAnswer.Accepted, "one header is the control");
        two.Should().Be(ApiAnswer.Refused);
    }

    /// <summary>A second call of the one step stops the app, also with the same settings.</summary>
    [Fact(DisplayName = "E-13: the one step called twice stops the start")]
    [Trait("AC", "E-13")]
    public async Task Should_Throw_When_TheOneStepIsCalledTwice()
    {
        await using var scenario = new TokenScenario();

        Func<Task> act = async () =>
        {
            await using TestApi api = await TestApi.StartAsync(
                scenario.Configure,
                scenario.Clock,
                services => services.AddHouseTokenAuthentication(scenario.Configure),
                TestContext.Current.CancellationToken);
        };

        (await act.Should().ThrowAsync<Exception>()).Which.Should().NotBeOfType<NotImplementedException>();
    }

    private static string MakeHeader(TokenScenario scenario) =>
        $"Bearer {scenario.GoodToken().SignedBy(scenario.K1)}";
}
