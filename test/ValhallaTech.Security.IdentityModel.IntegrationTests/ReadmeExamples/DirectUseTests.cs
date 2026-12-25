using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;
#region example: direct-use
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>direct-use</c>.</summary>
[Trait("AC", "AC-60")]
public class DirectUseTests
{
    /// <summary>The example makes a token and accepts it.</summary>
    [Fact(DisplayName = "AC-60 readme example direct-use: accepts the token that it makes")]
    public async Task Should_AcceptTheToken_When_TheExampleMakesIt()
    {
        TokenCheckResult result = await RunAsync();

        result.IsValid.Should().BeTrue("the error is {0}", result.Error);
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be("user-1");
    }

    private static async Task<TokenCheckResult> RunAsync()
    {
        #region example: direct-use
        // The issuer signs with ES384. This key lasts only as long as the program. A real issuer keeps its key.
        using var signingKey = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = "https://login.example.com",
            SigningKey = signingKey,
        });

        string token = await creator.CreateSignedAsync(new TokenDescription
        {
            Audience = "https://orders.example.com",
            Subject = "user-1",
            Claims = { ["client_id"] = "web-shop", ["jti"] = Guid.NewGuid().ToString() },
        });

        // The API gets only the public part of the key.
        string publicKey = await signingKey.ExportPublicJwkAsync();
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",
            IssuerKeys = { new JsonWebKey(publicKey) },
        });

        // A refused token gives no identity, and Error says why.
        TokenCheckResult result = await validator.CheckAsync(token);
        Console.WriteLine(result.IsValid
            ? $"Signed in: {result.Identity?.FindFirst("sub")?.Value}"
            : $"Refused: {result.Error}");
        #endregion

        return result;
    }
}
