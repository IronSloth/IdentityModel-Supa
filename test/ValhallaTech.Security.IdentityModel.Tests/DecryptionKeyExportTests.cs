using System.Buffers.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the named choice that writes a decryption key with its private part.</summary>
[Trait("AC", "AC-27")]
public class DecryptionKeyExportTests
{
    /// <summary>An exported decryption key holds <c>d</c>, and opens tokens again when it is read back.</summary>
    [Fact(DisplayName = "AC-27: exports a private key that decrypts again for ECDH-ES+A256KW")]
    public async Task Should_ExportD_When_DecryptionKeyIsExportedByName()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var original = DecryptionKey.Generate();

        string privateJwk = await original.ExportPrivateJwkAsync(ct);

        string privatePart = JsonNode.Parse(privateJwk)?["d"]?.GetValue<string>() ?? string.Empty;
        Base64Url.DecodeFromChars(privatePart).Should().HaveCount(48);

        using var readBack = DecryptionKey.FromJsonWebKey(new JsonWebKey(privateJwk));
        using var signingKey = SigningKey.Generate();
        var clock = new TestClock(TestClock.s_noon);
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = signingKey },
            clock);
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                IssuerKeys = { new JsonWebKey(await signingKey.ExportPublicJwkAsync(ct)) },
                DecryptionKeys = { readBack },
            },
            clock);

        string token = await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" },
            EncryptionKey.FromJsonWebKey(new JsonWebKey(await original.ExportPublicJwkAsync(ct))),
            ct);
        TokenCheckResult result = await validator.CheckAsync(token, ct);

        result.IsValid.Should().BeTrue("the key read back opens a token for the original public key");
        result.Identity.Should().NotBeNull();
        result.Identity.FindFirst("sub")?.Value.Should().Be("user-1");
    }
}
