using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-10: a key counts for its own issuer only. The API trusts the test issuer and two outside providers.</summary>
[Trait("AC", "AC-10")]
public class IssuerKeyOwnershipTests
{
    private const string ProviderOne = "https://provider.test";
    private const string ProviderTwo = "https://provider-two.test";

    /// <summary>The key that signs, and the token's <c>alg</c> and <c>iss</c>. A null <c>iss</c> is left out.</summary>
    private static readonly Dictionary<string, (string Key, string Algorithm, string? Issuer)> s_refusedRows = new()
    {
        ["refuses p1 for the test issuer"] = ("p1", "RS256", TokenScenario.Issuer),
        ["refuses k1 for the first provider"] = ("k1", "ES384", ProviderOne),
        ["refuses k1 for an unknown issuer"] = ("k1", "ES384", "https://unknown.test"),
        ["refuses k1 without an issuer"] = ("k1", "ES384", null),
        ["refuses a provider key that is also named k1 for the test issuer"] =
            ("provider k1", "RS256", TokenScenario.Issuer),
        ["refuses p2 with PS256 for the first provider"] = ("p2", "PS256", ProviderOne),
        ["refuses p2 with RS256 for the first provider"] = ("p2", "RS256", ProviderOne),
        ["refuses p1 with RS256 for the second provider"] = ("p1", "RS256", ProviderTwo),
        ["refuses p1 with PS256 for the first provider"] = ("p1", "PS256", ProviderOne),
        ["refuses p2 with RS256 for the second provider"] = ("p2", "RS256", ProviderTwo),
    };

    private static readonly Dictionary<string, (string Key, string Algorithm, string? Issuer)> s_acceptedRows = new()
    {
        ["accepts k1 for the test issuer"] = ("k1", "ES384", TokenScenario.Issuer),
        ["accepts p1 for the first provider"] = ("p1", "RS256", ProviderOne),
        ["accepts p2 for the second provider"] = ("p2", "PS256", ProviderTwo),
    };

    /// <summary>One case per refused token and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> RefusedRows =>
        TestRows.ForBothRoutes("AC-10 T-5", s_refusedRows.Keys);

    /// <summary>One case per trusted issuer and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> AcceptedRows =>
        TestRows.ForBothRoutes("AC-10 T-5", s_acceptedRows.Keys);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> UnnamedProviderRows =>
        TestRows.ForBothRoutes("AC-10 T-5", ["refuses the second provider when only the first is named"]);

    /// <summary>One case per route. This is not a row of the AC-10 table.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> SameAlgorithmRows =>
        TestRows.ForBothRoutes("AC-10 T-5", ["refuses p2 for the first provider when both providers have RS256"]);

    /// <summary>One case per route. This is not a row of the AC-10 table.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> GivenKeyRows =>
        TestRows.ForBothRoutes("AC-10 T-5", ["refuses p2 for the first provider when the app gives both keys itself"]);

    /// <summary>A trusted key does not work for another issuer, or for another algorithm than its issuer's.</summary>
    [Theory]
    [MemberData(nameof(RefusedRows))]
    public async Task Should_RefuseTheToken_When_TheKeyBelongsToAnotherIssuer(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        Dictionary<string, TestKey> keys = PublishKeys(scenario);
        TokenChecker checker = await StartAsync(scenario, route);

        await checker.ShouldRefuseAsync(MakeToken(scenario, keys, s_refusedRows[row]), row);
    }

    /// <summary>Each trusted issuer's own token is accepted.</summary>
    [Theory]
    [MemberData(nameof(AcceptedRows))]
    public async Task Should_AcceptTheToken_When_ATrustedIssuerSignedItWithItsOwnKey(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        Dictionary<string, TestKey> keys = PublishKeys(scenario);
        TokenChecker checker = await StartAsync(scenario, route);

        await checker.ShouldAcceptAsync(MakeToken(scenario, keys, s_acceptedRows[row]), row);
    }

    /// <summary>A provider that the API does not name is not trusted, even when another one is named.</summary>
    [Theory]
    [MemberData(nameof(UnnamedProviderRows))]
    public async Task Should_RefuseTheToken_When_ItsProviderIsNotNamed(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        Dictionary<string, TestKey> keys = PublishKeys(scenario);
        TokenChecker checker = await scenario.StartAsync(
            route,
            options => options.OutsideProviders.Add(new OutsideProvider(ProviderOne, "RS256")));
        await checker.ShouldAcceptAsync(MakeToken(scenario, keys, ("p1", "RS256", ProviderOne)), "p1 as a control");

        await checker.ShouldRefuseAsync(MakeToken(scenario, keys, ("p2", "PS256", ProviderTwo)), row);
    }

    /// <summary>A provider's key works for its own issuer only, also when another provider has the same algorithm.</summary>
    [Theory]
    [MemberData(nameof(SameAlgorithmRows))]
    public async Task Should_RefuseTheToken_When_AnotherProviderHasTheSameAlgorithm(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        scenario.PublishKey(ProviderOne, "p1", "RS256");
        TestKey p2 = scenario.PublishKey(ProviderTwo, "p2", "RS256");
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.OutsideProviders.Add(new OutsideProvider(ProviderOne, "RS256"));
            options.OutsideProviders.Add(new OutsideProvider(ProviderTwo, "RS256"));
        });
        await checker.ShouldAcceptAsync(scenario.TokenFor(ProviderTwo, p2).SignedBy(p2), "p2 for its own issuer");

        await checker.ShouldRefuseAsync(scenario.TokenFor(ProviderOne, p2).SignedBy(p2), row);
    }

    /// <summary>A provider's key works for its own issuer only, also when the app gives the keys itself.</summary>
    [Theory]
    [MemberData(nameof(GivenKeyRows))]
    public async Task Should_RefuseTheToken_When_TheGivenKeyBelongsToAnotherProvider(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TestKey p1 = scenario.CreateKey("p1", "RS256");
        TestKey p2 = scenario.CreateKey("p2", "RS256");
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.OutsideProviders.Add(WithGivenKey(ProviderOne, p1));
            options.OutsideProviders.Add(WithGivenKey(ProviderTwo, p2));
        });
        await checker.ShouldAcceptAsync(scenario.TokenFor(ProviderTwo, p2).SignedBy(p2), "p2 for its own issuer");

        await checker.ShouldRefuseAsync(scenario.TokenFor(ProviderOne, p2).SignedBy(p2), row);
    }

    private static OutsideProvider WithGivenKey(string issuer, TestKey key) =>
        new(issuer, key.Algorithm) { Keys = { new JsonWebKey(key.PublicJwk().ToJsonString()) } };

    private static Dictionary<string, TestKey> PublishKeys(TokenScenario scenario) => new()
    {
        ["k1"] = scenario.K1,
        ["p1"] = scenario.PublishKey(ProviderOne, "p1", "RS256"),
        ["provider k1"] = scenario.PublishKey(ProviderOne, "k1", "RS256"),
        ["p2"] = scenario.PublishKey(ProviderTwo, "p2", "PS256"),
    };

    private static Task<TokenChecker> StartAsync(TokenScenario scenario, Route route) =>
        scenario.StartAsync(route, options =>
        {
            options.OutsideProviders.Add(new OutsideProvider(ProviderOne, "RS256"));
            options.OutsideProviders.Add(new OutsideProvider(ProviderTwo, "PS256"));
        });

    private static string MakeToken(
        TokenScenario scenario,
        Dictionary<string, TestKey> keys,
        (string Key, string Algorithm, string? Issuer) row)
    {
        TestKey key = keys[row.Key];

        return scenario.TokenFor(TokenScenario.Issuer, key)
            .WithHeader("alg", row.Algorithm)
            .WithClaim("iss", row.Issuer)
            .SignedBy(key);
    }
}
