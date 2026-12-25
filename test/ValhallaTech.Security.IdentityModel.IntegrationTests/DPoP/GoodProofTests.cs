using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-39: a valid proof is accepted.</summary>
[Trait("AC", "AC-39")]
public class GoodProofTests
{
    /// <summary>The good request of each row.</summary>
    private static readonly Dictionary<string, Func<DPoPCaller, TokenScenario, DPoPRequest>> s_rows = new()
    {
        ["accepts the good request"] = (caller, _) => caller.GoodRequest(),
        ["accepts POST with htm POST"] = (caller, _) =>
            caller.RequestWith(caller.BoundToken(), proof => proof.WithClaim("htm", "POST")) with { Method = "POST" },
        ["accepts a request with a query that htu does not have"] = (caller, _) =>
            caller.GoodRequest() with { Query = "?x=1" },
        ["accepts htu with an uppercase host and the default port"] = (caller, _) =>
            caller.RequestWith(caller.BoundToken(), proof => proof.WithClaim("htu", "https://API.test:443/me")),
        ["accepts iat 59 seconds ago"] = (caller, scenario) => WithIssuedAt(caller, scenario, -59),
        ["accepts iat 59 seconds ahead"] = (caller, scenario) => WithIssuedAt(caller, scenario, 59),
    };

    /// <summary>One case per variation.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-39", s_rows.Keys);

    /// <summary>The API accepts the request, and learns the token's <c>sub</c>.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AcceptTheRequest_When_TheProofIsValid(string row)
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);

        await api.ShouldAnswerAsync(s_rows[row](caller, scenario), DPoPAnswer.Accepted, row);
    }

    /// <summary>A token works for as many requests as the caller makes proofs.</summary>
    [Fact(DisplayName = "AC-39: accepts the same bound token again with a new proof")]
    public async Task Should_AcceptTheTokenAgain_When_TheProofIsNew()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        string token = caller.BoundToken();

        await api.ShouldAnswerAsync(caller.RequestWith(token), DPoPAnswer.Accepted, "the first proof");
        await api.ShouldAnswerAsync(caller.RequestWith(token), DPoPAnswer.Accepted, "a new proof");
    }

    /// <summary>With the named choice, a caller can use a P-521 key.</summary>
    [Fact(DisplayName = "AC-39: accepts ES512 when the API made that choice")]
    public async Task Should_AcceptES512_When_TheApiAllowsIt()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario, "ES512");
        await using DPoPApi api = await DPoPApi.StartAsync(scenario, configure: options => options.AllowES512 = true);

        await api.ShouldAnswerAsync(caller.GoodRequest(), DPoPAnswer.Accepted, "a proof with ES512");
    }

    private static DPoPRequest WithIssuedAt(DPoPCaller caller, TokenScenario scenario, int seconds) => caller.RequestWith(
        caller.BoundToken(),
        proof => proof.WithClaim("iat", scenario.Clock.GetUtcNow().ToUnixTimeSeconds() + seconds));
}
