using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-30: another token type is accepted only from the issuer it is named for.</summary>
[Trait("AC", "AC-30")]
public class TokenTypeTests
{
    private const string Provider = "https://provider.test";
    private const string OtherProvider = "https://provider-two.test";

    /// <summary>Who sends the token, its <c>typ</c>, and the result. A null <c>typ</c> is left out.</summary>
    private static readonly Dictionary<string, (bool IsFromProvider, string? Type, bool IsAccepted)> s_rows = new()
    {
        ["accepts JWT from the provider"] = (true, "JWT", true),
        ["refuses at+jwt from the provider"] = (true, "at+jwt", false),
        ["refuses a missing type from the provider"] = (true, null, false),
        ["refuses JWT from the test issuer"] = (false, "JWT", false),
        ["accepts at+jwt from the test issuer"] = (false, "at+jwt", true),
    };

    /// <summary>
    /// Who sends the token when <c>JWT</c> is named for the main issuer, the accepted type and the refused one. A null type
    /// is left out.
    /// </summary>
    private static readonly Dictionary<string, (bool IsFromProvider, string Accepted, string? Refused)> s_mainTypeRows = new()
    {
        ["accepts only JWT from the test issuer when JWT is named for it"] = (false, "JWT", "at+jwt"),
        ["refuses a missing type from the test issuer when JWT is named for it"] = (false, "JWT", null),
        ["accepts only at+jwt from the provider when JWT is named for the test issuer"] = (true, "at+jwt", "JWT"),
    };

    private static readonly Dictionary<string, Action<TokenValidatorOptions>> s_emptyTypeRows = new()
    {
        ["an empty type for the provider is an error"] = options =>
            options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256") { TokenType = string.Empty }),
        ["an empty type for the main issuer is an error"] = options => options.TokenType = string.Empty,
    };

    /// <summary>One case per issuer, type and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-30", s_rows.Keys);

    /// <summary>One case per issuer and route. These are not rows of the AC-30 table.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> MainTypeRows =>
        TestRows.ForBothRoutes("AC-30", s_mainTypeRows.Keys);

    /// <summary>One case per route. This is not a row of the AC-30 table.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> OtherProviderRows =>
        TestRows.ForBothRoutes("AC-30", ["refuses JWT from the second provider when JWT is named for the first"]);

    /// <summary>One case per setting and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> EmptyTypeRows =>
        TestRows.ForBothRoutes("AC-30", s_emptyTypeRows.Keys);

    /// <summary>The type named for the provider replaces the usual one there, and changes nothing for the test issuer.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AcceptTheNamedTypeFromItsIssuerOnly_When_AProviderHasItsOwnType(string row, Route route)
    {
        (bool isFromProvider, string? type, bool isAccepted) = s_rows[row];
        await using var scenario = new TokenScenario();
        TestKey providerKey = scenario.PublishKey(Provider, "p1", "RS256");
        TestKey key = isFromProvider ? providerKey : scenario.K1;
        string issuer = isFromProvider ? Provider : TokenScenario.Issuer;
        TokenChecker checker = await scenario.StartAsync(
            route,
            options => options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256") { TokenType = "JWT" }));

        await checker.ShouldAnswerAsync(
            isAccepted,
            scenario.TokenFor(issuer, key).WithHeader("typ", type).SignedBy(key),
            row);
    }

    /// <summary>The type named for the main issuer replaces the usual one there, and changes nothing for the provider.</summary>
    [Theory]
    [MemberData(nameof(MainTypeRows))]
    public async Task Should_AcceptTheNamedTypeFromItsIssuerOnly_When_TheMainIssuerHasItsOwnType(string row, Route route)
    {
        (bool isFromProvider, string accepted, string? refused) = s_mainTypeRows[row];
        await using var scenario = new TokenScenario();
        TestKey providerKey = scenario.PublishKey(Provider, "p1", "RS256");
        TestKey key = isFromProvider ? providerKey : scenario.K1;
        TestToken token = scenario.TokenFor(isFromProvider ? Provider : TokenScenario.Issuer, key);
        await using TokenChecker checker = await TokenChecker.StartAsync(
            route,
            options =>
            {
                scenario.Configure(options);
                options.TokenType = "JWT";
                options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256"));
            },
            scenario.Clock);

        await checker.ShouldAcceptAsync(token.WithHeader("typ", accepted).SignedBy(key), accepted);
        await checker.ShouldRefuseAsync(token.WithHeader("typ", refused).SignedBy(key), refused ?? "no type");
    }

    /// <summary>The type named for one provider changes nothing for another provider.</summary>
    [Theory]
    [MemberData(nameof(OtherProviderRows))]
    public async Task Should_RefuseTheType_When_ItIsNamedForAnotherProvider(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(OtherProvider, "p2", "RS256");
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256") { TokenType = "JWT" });
            options.OutsideProviders.Add(new OutsideProvider(OtherProvider, "RS256"));
        });
        TestToken token = scenario.TokenFor(OtherProvider, key);
        await checker.ShouldAcceptAsync(token.SignedBy(key), "at+jwt from the second provider");

        await checker.ShouldRefuseAsync(token.WithHeader("typ", "JWT").SignedBy(key), row);
    }

    /// <summary>An empty type would not say which tokens to accept, so nothing starts.</summary>
    [Theory]
    [MemberData(nameof(EmptyTypeRows))]
    public async Task Should_ThrowNamingTheType_When_TheNamedTypeIsEmpty(string row, Route route)
    {
        await using var scenario = new TokenScenario();

        Func<Task> act = async () =>
        {
            await using TokenChecker checker = await TokenChecker.StartAsync(
                route,
                scenario.Configure + s_emptyTypeRows[row],
                scenario.Clock);
        };

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().ContainEquivalentOf("type");
    }
}
