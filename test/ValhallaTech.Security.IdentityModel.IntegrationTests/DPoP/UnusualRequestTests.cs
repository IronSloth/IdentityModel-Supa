using System;
using System.Threading.Tasks;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>Unusual requests to an API with DPoP on end with the normal refusal.</summary>
public class UnusualRequestTests
{
    /// <summary>A thumbprint with half of a surrogate pair is no text, so the token names no key.</summary>
    [Fact(DisplayName = "DPoP API: refuses a token whose jkt has half of a surrogate pair")]
    public async Task Should_RefuseTheToken_When_TheThumbprintIsNoText()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);
        TestToken good = caller.Bind(scenario.GoodToken());
        string claims = good.Claims.ToJsonString().Replace("\"jkt\":\"", "\"jkt\":\"\\ud800", StringComparison.Ordinal);
        string token = TestToken.Write(good.Header.ToJsonString(), claims, data => scenario.K1.Sign(data, "ES384"));

        await api.ShouldAnswerAsync(caller.RequestWith(token), DPoPAnswer.TokenRefused, claims);
    }

    /// <summary>The API never chooses one of two tokens, also when both are good.</summary>
    [Fact(DisplayName = "DPoP API: refuses a request with two Authorization headers")]
    public async Task Should_RefuseTheRequest_When_ItHasTwoTokens()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);
        DPoPRequest good = caller.GoodRequest();
        string authorization = good.Authorization.ToString();

        await api.ShouldAnswerAsync(
            good with { Authorization = new StringValues([authorization, authorization]) },
            DPoPAnswer.TokenRefused,
            "a good request with its token twice");
    }
}
