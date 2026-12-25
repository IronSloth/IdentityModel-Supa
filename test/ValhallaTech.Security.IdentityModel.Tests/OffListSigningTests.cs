using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests that no public member makes a token with an algorithm off the house list.</summary>
[Trait("AC", "AC-4")]
public class OffListSigningTests
{
    /// <summary>Keys that do not fit, though the algorithm that comes with them is on the list.</summary>
    private static readonly Dictionary<string, (ECCurve Curve, Func<ECDsa, SigningKey> MakeKey)> s_wrongKeys = new()
    {
        ["FromECDsa with a P-256 key"] =
            (ECCurve.NamedCurves.nistP256, key => SigningKey.FromECDsa(key, SigningAlgorithms.ES384, "k1")),
        ["FromJsonWebKey with a P-256 key that names ES384"] =
            (ECCurve.NamedCurves.nistP256, key => SigningKey.FromJsonWebKey(NewES384Key(key).ToJsonWebKey())),
        ["FromJsonWebKey with a key for encryption"] =
            (ECCurve.NamedCurves.nistP384, key => SigningKey.FromJsonWebKey(NewES384Key(key).With("use", "enc").ToJsonWebKey())),
    };

    /// <summary>One row for each key that does not fit.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>Every way to get a signing key refuses the algorithm by name, so there is no key to make a token with.</summary>
    [Theory(DisplayName = "AC-4: refuses")]
    [InlineData("none", Label = "none")]
    [InlineData("ES256", Label = "ES256")]
    [InlineData("ES256K", Label = "ES256K")]
    [InlineData("EdDSA", Label = "EdDSA")]
    [InlineData("Ed25519", Label = "Ed25519")]
    [InlineData("Ed448", Label = "Ed448")]
    [InlineData("HS256", Label = "HS256")]
    [InlineData("HS384", Label = "HS384")]
    [InlineData("HS512", Label = "HS512")]
    [InlineData("RS256", Label = "RS256")]
    [InlineData("RS384", Label = "RS384")]
    [InlineData("RS512", Label = "RS512")]
    [InlineData("PS256", Label = "PS256")]
    [InlineData("PS384", Label = "PS384")]
    [InlineData("PS512", Label = "PS512")]
    [InlineData("ML-DSA-44", Label = "ML-DSA-44")]
    public async Task Should_MakeNoToken_When_AlgorithmIsOffTheList(string algorithm)
    {
        using ECDsa ecKey = NewEcKeyFor(algorithm);
        using MLDsa? mlDsaKey = algorithm == "ML-DSA-44" && MLDsa.IsSupported
            ? MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44)
            : null;
        JsonWebKey jsonWebKey = NewJsonWebKeyFor(algorithm, ecKey);
        var ways = new Dictionary<string, Func<SigningKey>>
        {
            [nameof(SigningKey.Generate)] = () => SigningKey.Generate(algorithm),
            [nameof(SigningKey.FromECDsa)] = () => SigningKey.FromECDsa(ecKey, algorithm),
            [nameof(SigningKey.FromJsonWebKey)] = () => SigningKey.FromJsonWebKey(jsonWebKey),
        };
        if (mlDsaKey is not null)
        {
            ways[nameof(SigningKey.FromMLDsa)] = () => SigningKey.FromMLDsa(mlDsaKey);
        }

        foreach ((string way, Func<SigningKey> makeKey) in ways)
        {
            Func<Task<string>> act = () => MakeTokenAsync(makeKey);

            await act.Should()
                .ThrowAsync<ArgumentException>("{0} takes no key for {1}", way, algorithm)
                .WithMessage($"*{algorithm}*");
        }
    }

    /// <summary>A key of another curve or for another use makes no token. The error names the key or what is wrong.</summary>
    [Theory(DisplayName = "AC-4: refuses")]
    [MemberData(nameof(WrongKeys))]
    public async Task Should_MakeNoToken_When_KeyDoesNotFitTheAlgorithm(string name)
    {
        (ECCurve curve, Func<ECDsa, SigningKey> makeKey) = s_wrongKeys[name];
        using var key = ECDsa.Create(curve);

        Func<Task<string>> act = () => MakeTokenAsync(() => makeKey(key));

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().ContainAny("k1", "ES384", "P-256", "enc");
    }

    /// <summary>Without a signing key there is no token.</summary>
    [Fact(DisplayName = "AC-4: refuses no key at all")]
    public async Task Should_MakeNoToken_When_ThereIsNoSigningKey()
    {
        Func<Task<string>> act = () => MakeTokenAsync(() => null);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*{nameof(TokenCreatorOptions.SigningKey)}*");
    }

    /// <summary>Makes a token with every named choice made.</summary>
    private static async Task<string> MakeTokenAsync(Func<SigningKey?> makeKey)
    {
        using SigningKey? key = makeKey();
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = TestToken.Issuer,
            SigningKey = key,
            AllowES512 = true,
            AllowMLDsa = true,
        });

        return await creator.CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" },
            TestContext.Current.CancellationToken);
    }

    private static JsonObject NewES384Key(ECDsa key) => TestKeys.Private(key, "k1", SigningAlgorithms.ES384);

    /// <summary>Makes an EC key of the matching curve, or a P-384 key when the algorithm uses no curve of this kind.</summary>
    private static ECDsa NewEcKeyFor(string algorithm) => algorithm switch
    {
        "ES256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        "ES256K" => ECDsa.Create(ECCurve.CreateFromValue(TestKeys.Secp256k1)),
        _ => TestKeys.NewP384(),
    };

    /// <summary>Makes a private JSON Web Key of the kind that the algorithm uses.</summary>
    private static JsonWebKey NewJsonWebKeyFor(string algorithm, ECDsa ecKey)
    {
        JsonObject jwk = algorithm switch
        {
            "none" or "ES256" => TestKeys.Private(ecKey, "k1", algorithm),
            "ES256K" => TestKeys.Private(ecKey, "k1", algorithm).With("crv", "secp256k1"),
            "EdDSA" or "Ed25519" => TestKeys.Random("OKP", "k1", algorithm, ("x", 32), ("d", 32)).With("crv", "Ed25519"),
            "Ed448" => TestKeys.Random("OKP", "k1", algorithm, ("x", 57), ("d", 57)).With("crv", "Ed448"),
            "HS256" or "HS384" or "HS512" => TestKeys.Random("oct", "k1", algorithm, ("k", 64)),
            "ML-DSA-44" => TestKeys.Random("AKP", "k1", algorithm, ("pub", 1312), ("priv", 32)),
            _ => TestKeys.PrivateRsa(3072, "k1", algorithm),
        };

        return jwk.ToJsonWebKey();
    }
}
