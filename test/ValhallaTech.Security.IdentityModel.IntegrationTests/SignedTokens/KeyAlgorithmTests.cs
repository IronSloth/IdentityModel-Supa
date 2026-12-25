using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-6: a key counts for one algorithm only.</summary>
[Trait("AC", "AC-6")]
public class KeyAlgorithmTests
{
    private const string Provider = "https://provider.test";

    /// <summary>Each row publishes its key and makes its token.</summary>
    private static readonly Dictionary<string, Func<TokenScenario, string>> s_rows = new()
    {
        ["refuses ES512 from a P-521 key under kid k1"] = scenario =>
        {
            TestKey key = scenario.CreateKey("k1", "ES512");

            return scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key);
        },
        ["refuses ES384 from a P-384 key published for ES512"] =
            scenario => MakeWithChangedKey(scenario, "alg", "ES512"),
        ["refuses ES384 from a P-384 key published for encryption"] =
            scenario => MakeWithChangedKey(scenario, "use", "enc"),
        ["refuses ML-DSA-87 from an ML-DSA-65 key"] = scenario =>
        {
            TestKey key = scenario.PublishKey(TokenScenario.Issuer, "ml-dsa", "ML-DSA-65");

            return scenario.TokenFor(TokenScenario.Issuer, key).WithHeader("alg", "ML-DSA-87").SignedBy(key);
        },
    };

    /// <summary>One case per key and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-6 T-2", s_rows.Keys);

    /// <summary>With every named choice made, a key still does not work for another algorithm or use.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheToken_When_TheKeyIsForAnotherAlgorithm(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        scenario.PublishKey(Provider, "p1", "RS256");
        string token = s_rows[row](scenario);
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.AllowES512 = true;
            options.AllowMLDsa = true;
            options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256"));
        });

        await checker.ShouldRefuseAsync(token, row);
    }

    private static string MakeWithChangedKey(TokenScenario scenario, string member, string value)
    {
        TestKey key = scenario.CreateKey("changed", "ES384");
        JsonObject jwk = key.PublicJwk();
        jwk[member] = value;
        scenario.Issuers.Publish(TokenScenario.Issuer, jwk);

        return scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key);
    }
}
