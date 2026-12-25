using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-29: outside RSA tokens need a named provider and 3072 bits.</summary>
[Trait("AC", "AC-29")]
public class OutsideProviderTests
{
    private const string Provider = "https://provider.test";

    /// <summary>The algorithm that the API names for the provider, the token's algorithm, the key's size and the result.</summary>
    private static readonly Dictionary<string, (string? Named, string Algorithm, int Bits, bool IsAccepted)> s_rows = new()
    {
        ["refuses RS256 when no provider is named"] = (null, "RS256", 3072, false),
        ["refuses PS256 when no provider is named"] = (null, "PS256", 3072, false),
        ["accepts RS256 with 3072 bits when RS256 is named"] = ("RS256", "RS256", 3072, true),
        ["accepts RS256 with 4096 bits when RS256 is named"] = ("RS256", "RS256", 4096, true),
        ["refuses RS256 with 3008 bits when RS256 is named"] = ("RS256", "RS256", 3008, false),
        ["refuses RS256 with 2048 bits when RS256 is named"] = ("RS256", "RS256", 2048, false),
        ["refuses PS256 when RS256 is named"] = ("RS256", "PS256", 3072, false),
        ["refuses RS512 when RS256 is named"] = ("RS256", "RS512", 3072, false),
        ["accepts PS256 with 3072 bits when PS256 is named"] = ("PS256", "PS256", 3072, true),
        ["refuses PS256 with 2048 bits when PS256 is named"] = ("PS256", "PS256", 2048, false),
    };

    /// <summary>The algorithm that the API names for the provider, and the token's algorithm.</summary>
    private static readonly Dictionary<string, (string Named, string Algorithm)> s_keyWithoutAlgorithmRows = new()
    {
        ["accepts RS256 when RS256 is named"] = ("RS256", "RS256"),
        ["refuses PS256 when RS256 is named"] = ("RS256", "PS256"),
        ["accepts PS256 when PS256 is named"] = ("PS256", "PS256"),
        ["refuses RS256 when PS256 is named"] = ("PS256", "RS256"),
    };

    /// <summary>One case per setup and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-29", s_rows.Keys);

    /// <summary>One case per named algorithm and token. These are not rows of the AC-29 table.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeyWithoutAlgorithmRows =>
        TestRows.Once(
            "AC-29 an RSA key without alg gets the one algorithm that the app named for its provider",
            s_keyWithoutAlgorithmRows.Keys);

    /// <summary>
    /// The published key always has the token's own <c>alg</c>, so a refusal comes from the API's setup or the key's size.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AcceptOnlyTheNamedProvider_When_AnOutsideTokenIsSent(string row, Route route)
    {
        (string? named, string algorithm, int bits, bool isAccepted) = s_rows[row];
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(Provider, "p1", algorithm, bits);
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            if (named is not null)
            {
                options.OutsideProviders.Add(new OutsideProvider(Provider, named));
            }
        });

        await checker.ShouldAnswerAsync(isAccepted, scenario.TokenFor(Provider, key).SignedBy(key), row);
    }

    /// <summary>
    /// A provider's RSA key without <c>alg</c> gets the one algorithm that the app named for that provider, and counts only
    /// for that one.
    /// </summary>
    [Theory]
    [MemberData(nameof(KeyWithoutAlgorithmRows))]
    public async Task Should_UseTheNamedAlgorithmOnly_When_TheProviderKeyHasNoAlg(string row)
    {
        (string named, string algorithm) = s_keyWithoutAlgorithmRows[row];
        await using var scenario = new TokenScenario();
        TestKey key = scenario.CreateKey("p1", named);
        JsonObject jwk = key.PublicJwk();
        jwk.Remove("alg");
        scenario.Issuers.Publish(Provider, jwk);
        TokenChecker checker = await scenario.StartAsync(
            Route.Api,
            options => options.OutsideProviders.Add(new OutsideProvider(Provider, named)));

        await checker.ShouldAcceptAsync(scenario.TokenFor(Provider, key).SignedBy(key), $"{named}, the named algorithm");
        await checker.ShouldAnswerAsync(
            algorithm == named,
            scenario.TokenFor(Provider, key).WithHeader("alg", algorithm).SignedBy(key),
            row);
    }
}
