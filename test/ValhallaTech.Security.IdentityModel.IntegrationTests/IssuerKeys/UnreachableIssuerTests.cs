using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.IssuerKeys;

/// <summary>AC-35: an issuer that cannot be reached is trusted for 1 hour.</summary>
[Trait("AC", "AC-35")]
public class UnreachableIssuerTests
{
    private static readonly Dictionary<string, IssuerState> s_failures = new()
    {
        ["the connection is refused"] = IssuerState.RefusesConnection,
        ["status 503"] = IssuerState.SendsStatus503,
        ["the answer never completes"] = IssuerState.NeverCompletes,
        ["status 200 with the body not json"] = IssuerState.SendsNoJson,
    };

    /// <summary>The minutes at which the token is sent, and whether it is accepted then.</summary>
    private static readonly (int Minute, bool IsAccepted)[] s_answers =
        [(1, true), (30, true), (59, true), (61, false), (69, false)];

    /// <summary>One case per failure.</summary>
    public static IEnumerable<TheoryDataRow<string>> WhileRunning =>
        TestRows.Once("AC-35: trusts the last keys for 1 hour on failure", s_failures.Keys);

    /// <summary>One case per failure.</summary>
    public static IEnumerable<TheoryDataRow<string>> AtStart =>
        TestRows.Once("AC-35: starts with the issuer down and recovers from failure", s_failures.Keys);

    /// <summary>The issuer fails for 70 minutes and then works again. The app is not restarted.</summary>
    [Theory(Timeout = 60_000)]
    [MemberData(nameof(WhileRunning))]
    public async Task Should_TrustTheLastKeysForOneHour_When_TheIssuerFails(string row)
    {
        await using var scenario = new KeyRefreshScenario();
        string token = scenario.LongToken(scenario.K1);
        await using TokenChecker api = await TokenChecker.StartAsync(Route.Api, scenario.Configure, scenario.Clock);
        await api.ShouldAcceptAsync(token, "the token while the issuer works");

        scenario.Issuer.State = s_failures[row];
        foreach ((int minute, bool isAccepted) in s_answers)
        {
            scenario.MoveTo(TimeSpan.FromMinutes(minute));
            await scenario.FinishAsync(
                api.ShouldAnswerAsync(isAccepted, token, $"the token after {minute} minutes"),
                TestContext.Current.CancellationToken);
        }

        scenario.MoveTo(TimeSpan.FromMinutes(70));
        scenario.Issuer.State = IssuerState.Works;
        scenario.MoveTo(TimeSpan.FromMinutes(75));
        await api.ShouldAcceptAsync(token, "the token 5 minutes after the issuer works again");
    }

    /// <summary>The first read fails. The token counts 5 minutes after the issuer works, without a restart.</summary>
    [Theory(Timeout = 60_000)]
    [MemberData(nameof(AtStart))]
    public async Task Should_AcceptTheToken_When_TheIssuerWorksAfterTheStart(string row)
    {
        await using var scenario = new KeyRefreshScenario();
        scenario.Issuer.State = s_failures[row];
        string token = scenario.LongToken(scenario.K1);
        await using TokenChecker api = await TokenChecker.StartAsync(Route.Api, scenario.Configure, scenario.Clock);
        await scenario.FinishAsync(
            api.ShouldRefuseAsync(token, "the token while the issuer is down"),
            TestContext.Current.CancellationToken);

        scenario.MoveTo(TimeSpan.FromMinutes(1));
        scenario.Issuer.State = IssuerState.Works;
        scenario.MoveTo(TimeSpan.FromMinutes(6));

        await api.ShouldAcceptAsync(token, "the token 5 minutes after the issuer works");
    }

    /// <summary>
    /// <c>IssuerUnavailable</c> tells the app about a failed read while the last keys still count. A token with an unknown key
    /// ID causes each read here, because its check waits for the read.
    /// </summary>
    [Fact(DisplayName = "AC-35: says for an accepted token whether the last read of the keys failed")]
    public async Task Should_SayIssuerIsUnavailable_When_LastReadFailedAndKeysStillCount()
    {
        await using var scenario = new KeyRefreshScenario();
        string token = scenario.LongToken(scenario.K1);
        string unknown = scenario.LongToken(scenario.K1, "unknown");
        var options = new TokenValidatorOptions();
        scenario.Configure(options);
        var validator = new TokenValidator(options, scenario.Clock);

        TokenCheckResult before = await CheckAsync(token);
        scenario.Issuer.State = IssuerState.SendsStatus503;
        scenario.MoveTo(TimeSpan.FromMinutes(5));
        await CheckAsync(unknown);
        TokenCheckResult during = await CheckAsync(token);
        scenario.Issuer.State = IssuerState.Works;
        scenario.MoveTo(TimeSpan.FromMinutes(10));
        await CheckAsync(unknown);
        TokenCheckResult after = await CheckAsync(token);

        (before.IsValid, before.IssuerUnavailable).Should().Be((true, false), "the first read worked");
        (during.IsValid, during.IssuerUnavailable).Should().Be((true, true), "the last read failed and the keys still count");
        (after.IsValid, after.IssuerUnavailable).Should().Be((true, false), "the last read worked again");

        Task<TokenCheckResult> CheckAsync(string text) => validator.CheckAsync(text, TestContext.Current.CancellationToken);
    }
}
