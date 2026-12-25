using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-9: type and audience are always checked.</summary>
[Trait("AC", "AC-9")]
public class TypeAndAudienceTests
{
    /// <summary>The result of each row, and how its token differs from the good one.</summary>
    private static readonly Dictionary<string, (bool IsAccepted, Func<TestToken, TestToken> Change)> s_rows = new()
    {
        ["accepts typ at+jwt"] = (true, token => token.WithHeader("typ", "at+jwt")),
        ["accepts typ application/at+jwt"] = (true, token => token.WithHeader("typ", "application/at+jwt")),
        ["refuses a missing typ"] = (false, token => token.WithHeader("typ", null)),
        ["refuses typ JWT"] = (false, token => token.WithHeader("typ", "JWT")),
        ["refuses typ at+JWT"] = (false, token => token.WithHeader("typ", "at+JWT")),
        ["refuses typ dpop+jwt"] = (false, token => token.WithHeader("typ", "dpop+jwt")),
        ["refuses an ID token"] = (false, token => token.WithHeader("typ", "JWT").WithClaim("aud", "client-1")),
        ["refuses another audience"] = (false, token => token.WithClaim("aud", "https://other.test")),
        ["refuses a missing audience"] = (false, token => token.WithClaim("aud", null)),
        ["refuses an empty audience list"] = (false, token => token.WithClaim("aud", new JsonArray())),
        ["refuses the audience with a trailing slash"] = (false, token => token.WithClaim("aud", "https://api.test/")),
        ["accepts an audience list that holds the API"] =
            (true, token => token.WithClaim("aud", new JsonArray("https://other.test", "https://api.test"))),
    };

    /// <summary>One case per token and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-9 T-5", s_rows.Keys);

    /// <summary>Only an access token for this API is accepted.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AcceptOnlyAccessTokensForThisApi_When_TypeOrAudienceDiffers(string row, Route route)
    {
        (bool isAccepted, Func<TestToken, TestToken> change) = s_rows[row];
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route);

        await checker.ShouldAnswerAsync(isAccepted, change(scenario.GoodToken()).SignedBy(scenario.K1), row);
    }
}
