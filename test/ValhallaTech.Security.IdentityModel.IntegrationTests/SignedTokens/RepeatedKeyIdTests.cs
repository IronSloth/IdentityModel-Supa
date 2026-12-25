using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>
/// E-10, as AD-34 decides it: when a key ID repeats in a published key set, no key with that ID counts, and the other keys
/// still work. The good token is accepted in each case, because <c>k1</c> has its own ID.
/// </summary>
[Trait("AC", "E-10")]
public class RepeatedKeyIdTests
{
    /// <summary>Each row publishes keys under one ID, and gives the keys whose tokens it sends.</summary>
    private static readonly Dictionary<string, Func<TokenScenario, TestKey[]>> s_rows = new()
    {
        ["refuses an ES384 and an ES512 key under one kid"] = scenario => [Publish(scenario, "ES384"), Publish(scenario, "ES512")],
        ["refuses a key that is listed twice"] = scenario =>
        {
            TestKey key = Publish(scenario, "ES384");
            scenario.Issuers.Publish(TokenScenario.Issuer, key.PublicJwk());

            return [key];
        },
        ["refuses a signing key listed before an off-list key"] = scenario => [Publish(scenario, "ES384"), Publish(scenario, "ES256")],
        ["refuses a signing key listed after an off-list key"] = scenario => [Publish(scenario, "ES256"), Publish(scenario, "ES384")],
        ["refuses a signing key listed before an encryption key"] = scenario =>
            [Publish(scenario, "ES384"), PublishForEncryption(scenario)],
        ["refuses a signing key listed after an encryption key"] = scenario =>
            [PublishForEncryption(scenario), Publish(scenario, "ES384")],
    };

    /// <summary>One case per kind of repeat and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("E-10", s_rows.Keys);

    /// <summary>Every token signed with a key under a repeated ID is refused.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseEveryKeyWithThatId_When_AKeyIdRepeats(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TestKey[] keys = s_rows[row](scenario);
        TokenChecker checker = await scenario.StartAsync(route, options => options.AllowES512 = true);

        foreach (TestKey key in keys)
        {
            await checker.ShouldRefuseAsync(
                scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key),
                $"a token signed with the repeated {key.Algorithm} key");
        }
    }

    private static TestKey Publish(TokenScenario scenario, string algorithm) =>
        scenario.PublishKey(TokenScenario.Issuer, "repeated", algorithm);

    private static TestKey PublishForEncryption(TokenScenario scenario)
    {
        TestKey key = scenario.CreateKey("repeated", "ES384");
        JsonObject jwk = key.PublicJwk();
        jwk["use"] = "enc";
        jwk["alg"] = "ECDH-ES+A256KW";
        scenario.Issuers.Publish(TokenScenario.Issuer, jwk);

        return key;
    }
}
