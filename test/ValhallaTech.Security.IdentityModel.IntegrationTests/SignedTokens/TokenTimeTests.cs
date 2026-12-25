using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-11: times are checked with 60 seconds of difference. E-14: <c>nbf</c> is never later than <c>exp</c>.</summary>
public class TokenTimeTests
{
    /// <summary>The result of each row, and how its token differs from the good one. The number is the time now.</summary>
    private static readonly Dictionary<string, (bool IsAccepted, Func<TestToken, long, TestToken> Change)> s_rows = new()
    {
        ["accepts exp 59 seconds ago"] = (true, (token, now) => ExpireAt(token, now - 59)),
        ["refuses exp 61 seconds ago"] = (false, (token, now) => ExpireAt(token, now - 61)),
        ["accepts nbf 59 seconds ahead"] = (true, (token, now) => token.WithClaim("nbf", now + 59)),
        ["refuses nbf 61 seconds ahead"] = (false, (token, now) => token.WithClaim("nbf", now + 61)),
        ["refuses a missing exp"] = (false, (token, _) => token.WithClaim("exp", null)),
        ["refuses exp soon as text"] = (false, (token, _) => token.WithClaim("exp", "soon")),
    };

    /// <summary>One case per time and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-11", s_rows.Keys);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> ReversedTimes =>
        TestRows.ForBothRoutes("E-14", ["refuses nbf later than exp"]);

    /// <summary>A token is accepted until 60 seconds outside its own times, and never without an end.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    [Trait("AC", "AC-11")]
    public async Task Should_AllowSixtySecondsOfDifference_When_CheckingTimes(string row, Route route)
    {
        (bool isAccepted, Func<TestToken, long, TestToken> change) = s_rows[row];
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route);
        long now = scenario.Clock.GetUtcNow().ToUnixTimeSeconds();

        await checker.ShouldAnswerAsync(isAccepted, change(scenario.GoodToken(), now).SignedBy(scenario.K1), row);
    }

    /// <summary>Both times are within the allowed 60 seconds, so only their order is wrong.</summary>
    [Theory]
    [MemberData(nameof(ReversedTimes))]
    [Trait("AC", "E-14")]
    public async Task Should_RefuseTheToken_When_ItStartsAfterItEnds(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route);
        long now = scenario.Clock.GetUtcNow().ToUnixTimeSeconds();
        TestToken token = scenario.GoodToken().WithClaim("nbf", now + 30).WithClaim("exp", now + 20);

        await checker.ShouldRefuseAsync(token.SignedBy(scenario.K1), row);
    }

    /// <summary>Moves <c>iat</c> too, so that the token was made before it expired.</summary>
    private static TestToken ExpireAt(TestToken token, long time) =>
        token.WithClaim("iat", time - 600).WithClaim("exp", time);
}
