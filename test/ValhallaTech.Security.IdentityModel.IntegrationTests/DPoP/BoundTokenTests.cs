using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>
/// E-3: tokens of an outside provider follow the same DPoP rules. E-4: a token whose <c>cnf</c> or <c>jkt</c> is not of the
/// right kind is refused.
/// </summary>
public class BoundTokenTests
{
    private const string Provider = "https://provider.test";

    /// <summary>What each row sends with a token of the outside provider, and the answer.</summary>
    private static readonly Dictionary<string, (Func<DPoPCaller, TestToken, TestKey, DPoPRequest> Make, DPoPAnswer Answer)>
        s_providerRows = new()
        {
            ["refuses a token that names no key"] = (
                (caller, token, key) => caller.RequestWith(token.SignedBy(key)),
                DPoPAnswer.TokenRefused),
            ["refuses a token that names another key"] = (
                (caller, token, key) => caller.RequestWith(
                    token.WithClaim("cnf", new JsonObject { ["jkt"] = DPoPCaller.Hash("another key") }).SignedBy(key)),
                DPoPAnswer.TokenRefused),
            ["refuses a request with no proof"] = (
                (caller, token, key) => caller.RequestWith(caller.Bind(token).SignedBy(key)) with { Proofs = StringValues.Empty },
                DPoPAnswer.ProofRefused),
            ["refuses a proof for another method"] = (
                (caller, token, key) => caller.RequestWith(
                    caller.Bind(token).SignedBy(key),
                    proof => proof.WithClaim("htm", "POST")),
                DPoPAnswer.ProofRefused),
        };

    /// <summary>The value of <c>cnf</c> in each row, made from the thumbprint of the caller's key.</summary>
    private static readonly Dictionary<string, Func<string, JsonNode>> s_kindRows = new()
    {
        ["refuses cnf that is an object written as text"] = thumbprint => $$"""{"jkt":"{{thumbprint}}"}""",
        ["refuses cnf that is a list of one object"] = thumbprint =>
            new JsonArray(new JsonObject { ["jkt"] = thumbprint }),
        ["refuses jkt that is a number"] = _ => new JsonObject { ["jkt"] = 7 },
        ["refuses jkt that is a list"] = thumbprint => new JsonObject { ["jkt"] = new JsonArray(thumbprint) },
    };

    /// <summary>One case per request.</summary>
    public static IEnumerable<TheoryDataRow<string>> ProviderRows =>
        TestRows.Once("E-3 a token of an outside provider", s_providerRows.Keys);

    /// <summary>One case per wrong kind of value.</summary>
    public static IEnumerable<TheoryDataRow<string>> KindRows => TestRows.Once("E-4", s_kindRows.Keys);

    /// <summary>A token of the provider works like one of the main issuer: with a proof of its key, and only then.</summary>
    [Theory]
    [MemberData(nameof(ProviderRows))]
    [Trait("AC", "E-3")]
    public async Task Should_ApplyTheSameRules_When_TheTokenIsFromAnOutsideProvider(string row)
    {
        (Func<DPoPCaller, TestToken, TestKey, DPoPRequest> make, DPoPAnswer expected) = s_providerRows[row];
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(Provider, "p1", "RS256");
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(
            scenario,
            configure: options => options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256")));
        DPoPRequest good = caller.RequestWith(caller.Bind(scenario.TokenFor(Provider, key)).SignedBy(key));

        await api.ShouldAnswerAsync(good, DPoPAnswer.Accepted, "a bound token of the provider with a good proof");
        await api.ShouldAnswerAsync(good, DPoPAnswer.ProofRefused, "the same proof again");
        await api.ShouldAnswerAsync(make(caller, scenario.TokenFor(Provider, key), key), expected, row);
    }

    /// <summary>The value holds the right thumbprint where it can, so only its kind is wrong.</summary>
    [Theory]
    [MemberData(nameof(KindRows))]
    [Trait("AC", "E-4")]
    public async Task Should_RefuseTheToken_When_TheKeyIsNotNamedInTheRightKind(string row)
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);
        string token = scenario.GoodToken()
            .WithClaim("cnf", s_kindRows[row](DPoPCaller.ThumbprintOf(caller.PublicJwk())))
            .SignedBy(scenario.K1);

        await api.ShouldAnswerAsync(caller.RequestWith(token), DPoPAnswer.TokenRefused, row);
    }
}
