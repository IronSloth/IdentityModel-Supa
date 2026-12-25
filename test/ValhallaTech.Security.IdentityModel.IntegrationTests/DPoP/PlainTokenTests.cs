using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-40: with DPoP on, a token counts only with the DPoP scheme, a named key and a proof.</summary>
[Trait("AC", "AC-40")]
public class PlainTokenTests
{
    /// <summary>The request of each row.</summary>
    private static readonly Dictionary<string, Func<DPoPCaller, TokenScenario, DPoPRequest>> s_rows = new()
    {
        ["refuses Bearer with the good token and no proof"] = (_, scenario) =>
            new DPoPRequest($"Bearer {GoodToken(scenario)}", StringValues.Empty),
        ["refuses Bearer with the bound token and no proof"] = (caller, _) =>
            new DPoPRequest($"Bearer {caller.BoundToken()}", StringValues.Empty),
        ["refuses Bearer with the bound token and a good proof"] = (caller, _) =>
        {
            string token = caller.BoundToken();

            return caller.RequestWith(token) with { Authorization = $"Bearer {token}" };
        },
        ["refuses DPoP with the bound token and no proof"] = (caller, _) =>
            caller.GoodRequest() with { Proofs = StringValues.Empty },
        ["refuses DPoP with the good token that names no key and a good proof"] = (caller, scenario) =>
            caller.RequestWith(GoodToken(scenario)),
        ["refuses a request with no token"] = (_, _) => new DPoPRequest(StringValues.Empty, StringValues.Empty),
    };

    /// <summary>One case per request.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-40 T-16", s_rows.Keys);

    /// <summary>The answer is 401 and names the DPoP scheme.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AskForDPoP_When_TheRequestIsNoFullDPoPRequest(string row)
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);

        DPoPAnswer answer = await api.SendAsync(s_rows[row](caller, scenario));

        answer.Should().Be(DPoPAnswer.Refused(answer.Challenge));
        answer.Challenge.Should().StartWith("DPoP ").And.NotContain("Bearer");
    }

    private static string GoodToken(TokenScenario scenario) => scenario.GoodToken().SignedBy(scenario.K1);
}
