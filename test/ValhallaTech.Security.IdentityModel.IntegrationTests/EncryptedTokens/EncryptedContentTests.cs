using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-23: an encrypted token gives claims only from a checked signed token.</summary>
[Trait("AC", "AC-23")]
public class EncryptedContentTests
{
    /// <summary>What each token holds. All of them are encrypted to the API with the house pair.</summary>
    private static readonly Dictionary<string, Func<EncryptedScenario, string>> s_rows = new()
    {
        ["refuses the good claims as plain JSON"] = scenario => scenario.Signed.GoodToken().Claims.ToJsonString(),
        ["refuses a token with alg none"] = scenario => scenario.Signed.GoodToken().WithHeader("alg", "none").Unsigned(),
        ["refuses a token of an untrusted key with the kid of the trusted one"] = scenario =>
            scenario.Signed.GoodToken().SignedBy(scenario.Signed.CreateKey("k1", "ES384")),
        ["refuses the good token without its signature"] = scenario => scenario.Signed.GoodToken().Unsigned(),
        ["refuses the good token that ended 61 seconds ago"] = scenario =>
            scenario.Signed.GoodToken()
                .WithClaim("exp", scenario.Signed.Clock.GetUtcNow().ToUnixTimeSeconds() - 61)
                .SignedBy(scenario.Signed.K1),
        ["refuses the good token for another audience"] = scenario =>
            scenario.Signed.GoodToken().WithClaim("aud", "https://other.test").SignedBy(scenario.Signed.K1),
        ["refuses the good token with typ JWT"] = scenario =>
            scenario.Signed.GoodToken().WithHeader("typ", "JWT").SignedBy(scenario.Signed.K1),
        ["refuses another encrypted token that holds the good token"] = scenario => scenario.GoodEncryptedToken(),
        ["refuses nothing"] = _ => string.Empty,

        // One row for the form check. It shows that the token inside gets the checks of a token that arrives alone.
        ["refuses a signed token whose claims name sub twice"] = scenario =>
        {
            TestToken good = scenario.Signed.GoodToken();
            string claims = good.Claims.ToJsonString().Insert(1, $"\"sub\":\"{TokenScenario.Subject}\",");

            return TestToken.Write(good.Header.ToJsonString(), claims, data => scenario.Signed.K1.Sign(data, "ES384"));
        },
    };

    /// <summary>One case per content and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-23 T-12", s_rows.Keys);

    /// <summary>The token opens, but what it holds is refused, and the caller gets no claim.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_GiveNoClaim_When_TheContentIsNoGoodSignedToken(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId).Seal(s_rows[row](scenario));

        await checker.ShouldRefuseTheContentAsync(token, row);
    }
}
