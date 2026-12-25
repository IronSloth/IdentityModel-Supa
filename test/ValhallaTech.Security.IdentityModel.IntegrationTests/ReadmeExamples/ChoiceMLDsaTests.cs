using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: choice-mldsa
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>choice-mldsa</c>.</summary>
[Trait("AC", "AC-60")]
public class ChoiceMLDsaTests
{
    /// <summary>The API of the example accepts an ML-DSA-65 token of the example's issuer.</summary>
    [Fact(DisplayName = "AC-60 readme example choice-mldsa: signs with ML-DSA-65 and accepts the token")]
    public async Task Should_AcceptAnMLDsaToken_When_BothSidesAllowIt()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using var issuers = new TestIssuers();

        #region example: choice-mldsa
        // The issuer signs with ML-DSA-65. The operating system of both sides must support ML-DSA.
        using var signingKey = SigningKey.Generate(SigningAlgorithms.MLDsa65);
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = "https://login.example.com",
            SigningKey = signingKey,
            AllowMLDsa = true,
        });

        // The API accepts ML-DSA-65 and ML-DSA-87 beside ES384, and reads the public keys from the issuer.
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",
            AllowMLDsa = true,
            #endregion
            BackchannelHttpHandler = issuers,
            #region example: choice-mldsa
        });
        #endregion

        string publicKey = await signingKey.ExportPublicJwkAsync(cancellationToken);
        issuers.Publish("https://login.example.com", JsonNode.Parse(publicKey)!); // The library always writes an object.
        string token = await creator.CreateSignedAsync(
            new TokenDescription { Audience = "https://orders.example.com" },
            cancellationToken);
        TokenCheckResult result = await validator.CheckAsync(token, cancellationToken);
        TestToken.ReadText(TestToken.ReadHeader(token), "alg").Should().Be("ML-DSA-65");
        result.IsValid.Should().BeTrue("the error is {0}", result.Error);
    }
}
