using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-38: DPoP is off until the API turns it on. This is the guard of chain E.</summary>
[Trait("AC", "AC-38")]
public class BearerApiTests
{
    /// <summary>Without the DPoP setting, the API takes bearer tokens and never speaks of DPoP.</summary>
    [Fact(DisplayName = "AC-38: an API that does not turn DPoP on is an ordinary bearer API")]
    public async Task Should_WorkAsABearerApi_When_DPoPIsNotTurnedOn()
    {
        await using var scenario = new TokenScenario();
        await using DPoPApi api = await DPoPApi.StartWithAsync(scenario, dpop: null);
        string token = scenario.GoodToken().SignedBy(scenario.K1);

        DPoPAnswer withToken = await api.SendAsync(new DPoPRequest($"Bearer {token}", StringValues.Empty));
        DPoPAnswer withoutToken = await api.SendAsync(new DPoPRequest(StringValues.Empty, StringValues.Empty));

        withToken.Should().Be(DPoPAnswer.Accepted);
        withoutToken.Should().Be(DPoPAnswer.Refused(withoutToken.Challenge));
        withoutToken.Challenge.Should().StartWith("Bearer").And.NotContain("DPoP");
    }
}
