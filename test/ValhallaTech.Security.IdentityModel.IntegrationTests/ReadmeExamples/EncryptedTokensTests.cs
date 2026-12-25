using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: encrypted-tokens
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>encrypted-tokens</c>.</summary>
[Trait("AC", "AC-60")]
public class EncryptedTokensTests
{
    /// <summary>The API of the example opens and accepts the encrypted token.</summary>
    [Fact(DisplayName = "AC-60 readme example encrypted-tokens: opens and accepts the token that it encrypts")]
    public async Task Should_AcceptTheEncryptedToken_When_TheExampleMakesIt()
    {
        (string token, TokenCheckResult result) = await RunAsync();

        TestToken.ReadText(TestToken.ReadHeader(token), "enc").Should().Be("A256GCM");
        result.IsValid.Should().BeTrue("the error is {0}", result.Error);
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be("user-1");
    }

    private static async Task<(string Token, TokenCheckResult Result)> RunAsync()
    {
        #region example: encrypted-tokens
        // The API has a key pair for decryption only, and gives the public part to the issuer.
        using var decryptionKey = DecryptionKey.Generate();
        string encryptionKey = await decryptionKey.ExportPublicJwkAsync();

        // The issuer signs each token, and then encrypts it for this one API.
        using var signingKey = SigningKey.Generate();
        string issuerKey = await signingKey.ExportPublicJwkAsync();
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = "https://login.example.com",
            SigningKey = signingKey,
        });
        var recipient = EncryptionKey.FromJsonWebKey(new JsonWebKey(encryptionKey));
        string token = await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = "https://orders.example.com", Subject = "user-1" },
            recipient);

        // The API opens the token, and then checks the signed token inside.
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",
            IssuerKeys = { new JsonWebKey(issuerKey) },
            DecryptionKeys = { decryptionKey },
        });
        TokenCheckResult result = await validator.CheckAsync(token);
        #endregion

        return (token, result);
    }
}
