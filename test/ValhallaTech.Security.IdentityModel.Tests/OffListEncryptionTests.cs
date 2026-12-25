using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests that no public member encrypts with something off the house list. Key wrap and content encryption are never
/// parameters. They can only be the <c>alg</c> of a recipient's JSON Web Key.
/// </summary>
[Trait("AC", "AC-4")]
public class OffListEncryptionTests
{
    /// <summary>Recipient keys of another kind or curve. Each is refused in every way that takes it.</summary>
    private static readonly Dictionary<string, (ECCurve Curve, string Name)> s_curves = new()
    {
        ["a P-256 recipient key"] = (ECCurve.NamedCurves.nistP256, "P-256"),
        ["a P-521 recipient key"] = (ECCurve.NamedCurves.nistP521, "P-521"),
    };

    /// <summary>One row for each curve.</summary>
    public static IEnumerable<TheoryDataRow<string>> Curves => TestRows.Named(s_curves.Keys);

    /// <summary>A recipient key that names another key wrap or a content encryption makes no token.</summary>
    [Theory(DisplayName = "AC-4: refuses to encrypt with")]
    [InlineData("RSA1_5", Label = "RSA1_5")]
    [InlineData("RSA-OAEP", Label = "RSA-OAEP")]
    [InlineData("RSA-OAEP-256", Label = "RSA-OAEP-256")]
    [InlineData("dir", Label = "dir")]
    [InlineData("ECDH-ES", Label = "ECDH-ES")]
    [InlineData("ECDH-ES+A128KW", Label = "ECDH-ES+A128KW")]
    [InlineData("ECDH-ES+A192KW", Label = "ECDH-ES+A192KW")]
    [InlineData("A128KW", Label = "A128KW")]
    [InlineData("A256KW", Label = "A256KW")]
    [InlineData("A256GCMKW", Label = "A256GCMKW")]
    [InlineData("PBES2-HS512+A256KW", Label = "PBES2-HS512+A256KW")]
    [InlineData("A128GCM", Label = "A128GCM")]
    [InlineData("A192GCM", Label = "A192GCM")]
    [InlineData("A128CBC-HS256", Label = "A128CBC-HS256")]
    [InlineData("A192CBC-HS384", Label = "A192CBC-HS384")]
    [InlineData("A256CBC-HS512", Label = "A256CBC-HS512")]
    public async Task Should_MakeNoToken_When_AlgorithmIsOffTheList(string algorithm)
    {
        await ShouldMakeATokenAsync();
        using ECDiffieHellman key = TestEncryption.NewP384();
        JsonWebKey matching = MakeKeyFor(algorithm);
        var houseKind = TestEncryption.Public(key, "enc-1", algorithm).ToJsonWebKey();

        foreach (JsonWebKey jwk in new[] { matching, houseKind })
        {
            Func<Task<string>> act = () => MakeTokenAsync(() => EncryptionKey.FromJsonWebKey(jwk));

            await act.Should()
                .ThrowAsync<ArgumentException>("no {0} key is taken for {1}", jwk.Kty, algorithm)
                .WithMessage($"*{algorithm}*");
        }
    }

    /// <summary>A recipient key on another NIST curve makes no token, also when it names the house key wrap.</summary>
    [Theory(DisplayName = "AC-4: refuses")]
    [MemberData(nameof(Curves))]
    public async Task Should_MakeNoToken_When_RecipientKeyIsOnAnotherCurve(string name)
    {
        await ShouldMakeATokenAsync();
        (ECCurve curve, string curveName) = s_curves[name];
        using var key = ECDiffieHellman.Create(curve);
        using ECDiffieHellmanPublicKey publicKey = key.PublicKey;
        Func<Task<string>> fromObject = () => MakeTokenAsync(() => EncryptionKey.FromECDiffieHellman(publicKey, "enc-1"));
        Func<Task<string>> fromJwk = () => MakeTokenAsync(
            () => EncryptionKey.FromJsonWebKey(TestEncryption.Public(key, "enc-1").ToJsonWebKey()));

        // The error names the curve that the key has or the one that it needs.
        (await fromObject.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().ContainAny(curveName, "P-384");
        (await fromJwk.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().ContainAny(curveName, "P-384", "enc-1");
    }

    /// <summary>A recipient key for X25519 makes no token, also when it names the house key wrap.</summary>
    [Fact(DisplayName = "AC-4: refuses an X25519 recipient key")]
    public async Task Should_MakeNoToken_When_RecipientKeyIsForX25519()
    {
        await ShouldMakeATokenAsync();
        var jwk = TestKeys.Random("OKP", "enc-1", TestEncryption.Algorithm, ("x", 32))
            .With("crv", "X25519")
            .With("use", "enc")
            .ToJsonWebKey();

        Func<Task<string>> act = () => MakeTokenAsync(() => EncryptionKey.FromJsonWebKey(jwk));

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().ContainAny("X25519", "OKP", "enc-1");
    }

    /// <summary>Encryption never replaces the signature, so without a signing key there is no encrypted token.</summary>
    [Fact(DisplayName = "AC-4: refuses to encrypt without a signing key")]
    public async Task Should_MakeNoToken_When_ThereIsNoSigningKey()
    {
        await ShouldMakeATokenAsync();
        using ECDiffieHellman key = TestEncryption.NewP384();

        Func<Task<string>> act = () => MakeTokenAsync(
            () => EncryptionKey.FromJsonWebKey(TestEncryption.Public(key, "enc-1").ToJsonWebKey()),
            isSigned: false);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*{nameof(TokenCreatorOptions.SigningKey)}*");
    }

    /// <summary>Without a recipient's key there is no encrypted token, and no signed one in its place.</summary>
    [Fact(DisplayName = "AC-4: refuses to encrypt without a recipient key")]
    public async Task Should_MakeNoToken_When_ThereIsNoRecipientKey()
    {
        await ShouldMakeATokenAsync();

        Func<Task<string>> act = () => MakeTokenAsync(() => null!); // The null is what this test is about.

        await act.Should().ThrowAsync<ArgumentNullException>().WithParameterName("recipient");
    }

    /// <summary>The control of every test here: the same call with a right key makes an encrypted token.</summary>
    private static async Task ShouldMakeATokenAsync()
    {
        using ECDiffieHellman key = TestEncryption.NewP384();

        string token = await MakeTokenAsync(
            () => EncryptionKey.FromJsonWebKey(TestEncryption.Public(key, "enc-1").ToJsonWebKey()));

        token.Split('.').Should().HaveCount(5).And.NotContain(string.Empty, "a right key makes a token");
    }

    private static async Task<string> MakeTokenAsync(Func<EncryptionKey> makeRecipient, bool isSigned = true)
    {
        using var signingKey = SigningKey.Generate();
        EncryptionKey recipient = makeRecipient();
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = TestToken.Issuer,
            SigningKey = isSigned ? signingKey : null,
            AllowES512 = true,
            AllowMLDsa = true,
        });

        return await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" },
            recipient,
            TestContext.Current.CancellationToken);
    }

    /// <summary>Makes a JSON Web Key of the kind that the algorithm uses.</summary>
    private static JsonWebKey MakeKeyFor(string algorithm)
    {
        if (algorithm.StartsWith("RSA", StringComparison.Ordinal))
        {
            return TestKeys.PublicRsa(3072, "enc-1", algorithm).With("use", "enc").ToJsonWebKey();
        }

        if (algorithm.StartsWith("ECDH", StringComparison.Ordinal))
        {
            using ECDiffieHellman key = TestEncryption.NewP384();
            return TestEncryption.Public(key, "enc-1", algorithm).ToJsonWebKey();
        }

        return TestKeys.Random("oct", "enc-1", algorithm, ("k", 32)).With("use", "enc").ToJsonWebKey();
    }
}
