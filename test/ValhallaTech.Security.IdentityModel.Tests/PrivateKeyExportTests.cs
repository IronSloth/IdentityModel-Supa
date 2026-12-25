using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the named choice that writes a signing key with its private part.</summary>
[Trait("AC", "AC-27")]
public class PrivateKeyExportTests
{
    /// <summary>Whether this machine can check the rows for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>An exported EC key holds <c>d</c>, and signs again when it is read back.</summary>
    [Theory(DisplayName = "AC-27: exports a private key that signs again for")]
    [InlineData(SigningAlgorithms.ES384, 48, Label = "ES384")]
    [InlineData(SigningAlgorithms.ES512, 66, Label = "ES512")]
    public Task Should_ExportD_When_EcKeyIsExportedByName(string algorithm, int length) =>
        ShouldExportAndSignAgainAsync(algorithm, "d", length);

    /// <summary>An exported ML-DSA key holds its seed in <c>priv</c>, and signs again when it is read back.</summary>
    [Theory(
        DisplayName = "AC-27: exports a private key that signs again for",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    [InlineData(SigningAlgorithms.MLDsa65, Label = "ML-DSA-65")]
    [InlineData(SigningAlgorithms.MLDsa87, Label = "ML-DSA-87")]
    public Task Should_ExportSeed_When_MLDsaKeyIsExportedByName(string algorithm) =>
        ShouldExportAndSignAgainAsync(algorithm, "priv", 32);

    private static async Task ShouldExportAndSignAgainAsync(string algorithm, string privateMember, int length)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var original = SigningKey.Generate(algorithm);

        string privateJwk = await original.ExportPrivateJwkAsync(ct);

        string privatePart = JsonNode.Parse(privateJwk)?[privateMember]?.GetValue<string>() ?? string.Empty;
        Base64Url.DecodeFromChars(privatePart).Should().HaveCount(length);

        using var readBack = SigningKey.FromJsonWebKey(new JsonWebKey(privateJwk));
        var clock = new TestClock(TestClock.s_noon);
        var creator = new TokenCreator(
            new TokenCreatorOptions
            {
                Issuer = TestToken.Issuer,
                SigningKey = readBack,
                AllowES512 = true,
                AllowMLDsa = true,
            },
            clock);
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                AllowES512 = true,
                AllowMLDsa = true,
                IssuerKeys = { new JsonWebKey(await original.ExportPublicJwkAsync(ct)) },
            },
            clock);

        string token = await creator.CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" },
            ct);
        TokenCheckResult result = await validator.CheckAsync(token, ct);

        result.IsValid.Should().BeTrue("the key read back signs for the original public key");
        result.Identity.Should().NotBeNull();
        result.Identity.FindFirst("sub")?.Value.Should().Be("user-1");
    }
}
