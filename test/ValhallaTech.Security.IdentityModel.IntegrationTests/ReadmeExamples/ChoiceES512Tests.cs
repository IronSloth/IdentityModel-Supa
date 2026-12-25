using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: choice-es512
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>choice-es512</c>.</summary>
[Trait("AC", "AC-60")]
public class ChoiceES512Tests
{
    /// <summary>The API of the example accepts an ES512 token of the example's issuer.</summary>
    [Fact(DisplayName = "AC-60 readme example choice-es512: signs with ES512 and accepts the token")]
    public async Task Should_AcceptAnES512Token_When_BothSidesAllowIt()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using var issuers = new TestIssuers();

        #region example: choice-es512
        // The issuer signs with a P-521 key.
        using var signingKey = SigningKey.Generate(SigningAlgorithms.ES512);
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = "https://login.example.com",
            SigningKey = signingKey,
            AllowES512 = true,
        });

        // The API accepts ES512 beside ES384, and reads the public keys from the issuer.
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",
            AllowES512 = true,
            #endregion
            BackchannelHttpHandler = issuers,
            #region example: choice-es512
        });
        #endregion

        string publicKey = await signingKey.ExportPublicJwkAsync(cancellationToken);
        issuers.Publish("https://login.example.com", JsonNode.Parse(publicKey)!); // The library always writes an object.
        string token = await creator.CreateSignedAsync(
            new TokenDescription { Audience = "https://orders.example.com" },
            cancellationToken);
        TokenCheckResult result = await validator.CheckAsync(token, cancellationToken);
        TestToken.ReadText(TestToken.ReadHeader(token), "alg").Should().Be("ES512");
        result.IsValid.Should().BeTrue("the error is {0}", result.Error);
    }
}
