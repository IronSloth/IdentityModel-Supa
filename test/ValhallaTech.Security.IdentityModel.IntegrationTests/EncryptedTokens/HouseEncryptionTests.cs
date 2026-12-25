using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using AwesomeAssertions.Execution;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-18: encrypted tokens are signed first and use the house pair.</summary>
[Trait("AC", "AC-18")]
public class HouseEncryptionTests
{
    /// <summary>
    /// The library's token has the house form outside and a signed token inside, and both routes accept it.
    /// </summary>
    [Theory(DisplayName = "AC-18: makes the house form and it is accepted")]
    [InlineData(Route.Direct, Label = "direct use")]
    [InlineData(Route.Api, Label = "API")]
    public async Task Should_AcceptTheToken_When_TheLibraryEncryptedIt(Route route)
    {
        await using var scenario = new EncryptedScenario();
        using var signingKey = scenario.Signed.K1.ToSigningKey();
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TokenScenario.Issuer, SigningKey = signingKey },
            scenario.Signed.Clock);

        string token = await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            scenario.PublicKey(),
            TestContext.Current.CancellationToken);

        token.Split('.').Should().HaveCount(5).And.NotContain(string.Empty);
        AssertHouseHeader(TestToken.ReadHeader(token));
        string inside = TestEnvelope.Open(token, scenario.ApiKey).Content;
        inside.Split('.').Should().HaveCount(3);
        JsonElement innerHeader = TestToken.ReadHeader(inside);
        TestToken.ReadText(innerHeader, "alg").Should().Be("ES384");

        // The library chose the ID of the signing key, so the issuer publishes the key under that ID too.
        JsonObject publicJwk = scenario.Signed.K1.PublicJwk();
        publicJwk["kid"] = TestToken.ReadText(innerHeader, "kid");
        scenario.Signed.Issuers.Publish(TokenScenario.Issuer, publicJwk);
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        await checker.ShouldAcceptAsync(token, "the token that the library made");
    }

    private static void AssertHouseHeader(JsonElement header)
    {
        using var scope = new AssertionScope();
        TestToken.ReadText(header, "alg").Should().Be(TestEnvelope.HouseAlgorithm);
        TestToken.ReadText(header, "enc").Should().Be(TestEnvelope.HouseEncryption);
        TestToken.ReadText(header, "cty").Should().Be("JWT");
        TestToken.ReadText(header, "kid").Should().Be(EncryptedScenario.KeyId);
        header.EnumerateObject().Select(member => member.Name).Should().Contain("epk").And.NotContain("zip");
        if (header.TryGetProperty("epk", out JsonElement epk))
        {
            TestToken.ReadText(epk, "kty").Should().Be("EC");
            TestToken.ReadText(epk, "crv").Should().Be("P-384");
            epk.EnumerateObject().Select(member => member.Name).Should().NotContain("d");
        }
    }
}
