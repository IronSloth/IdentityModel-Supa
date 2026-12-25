using System;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the signing keys and providers that are refused (row E-11 of the plan's table).</summary>
public class KeyInputTests
{
    /// <summary>What an error says about a key whose ID is empty, so that there is no ID to name.</summary>
    private const string NamesTheKey = @"(?i)key|\bkid\b";

    /// <summary>Whether this machine can check the rows for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>An ECDSA object that holds only the public key cannot sign.</summary>
    [Fact(DisplayName = "E-11: refuses an ECDSA key without its private part")]
    public void Should_NameKey_When_ECDsaHasNoPrivatePart()
    {
        using ECDsa pair = TestKeys.NewP384();
        using var publicOnly = ECDsa.Create(pair.ExportParameters(includePrivateParameters: false));

        Action act = () => SigningKey.FromECDsa(publicOnly, keyId: "public-key").Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*public-key*");
    }

    /// <summary>An ML-DSA object that holds only the public key cannot sign.</summary>
    [Fact(
        DisplayName = "E-11: refuses an ML-DSA key without its private part",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    public void Should_NameKey_When_MLDsaHasNoPrivatePart()
    {
        using var pair = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var publicOnly = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, pair.ExportMLDsaPublicKey());

        Action act = () => SigningKey.FromMLDsa(publicOnly, "public-key").Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*public-key*");
    }

    /// <summary>A JSON Web Key that holds only the public key cannot sign.</summary>
    [Fact(DisplayName = "E-11: refuses a JSON Web Key without its private part")]
    public void Should_NameKey_When_JsonWebKeyHasNoPrivatePart()
    {
        JsonObject jwk = TestKeys.NewPublic("public-key");

        Action act = () => SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*public-key*");
    }

    /// <summary>An ECDSA key cannot get an empty ID.</summary>
    [Fact(DisplayName = "E-11: refuses an empty ID for an ECDSA key")]
    public void Should_NameKeyId_When_ECDsaKeyIdIsEmpty()
    {
        using ECDsa key = TestKeys.NewP384();

        Action act = () => SigningKey.FromECDsa(key, keyId: string.Empty).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>An ML-DSA key cannot get an empty ID.</summary>
    [Fact(
        DisplayName = "E-11: refuses an empty ID for an ML-DSA key",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    public void Should_NameKeyId_When_MLDsaKeyIdIsEmpty()
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        Action act = () => SigningKey.FromMLDsa(key, string.Empty).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>A JSON Web Key cannot have an empty ID.</summary>
    [Fact(DisplayName = "E-11: refuses an empty ID in a JSON Web Key")]
    public void Should_NameKeyId_When_JsonWebKeyIdIsEmpty()
    {
        using ECDsa key = TestKeys.NewP384();
        JsonObject jwk = TestKeys.Private(key, string.Empty, SigningAlgorithms.ES384);

        Action act = () => SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>An outside provider signs with <c>RS256</c> or <c>PS256</c>, written exactly so.</summary>
    [Theory(DisplayName = "E-11: refuses an outside provider with")]
    [InlineData("RS384", Label = "RS384")]
    [InlineData("PS512", Label = "PS512")]
    [InlineData("ES384", Label = "ES384")]
    [InlineData("HS256", Label = "HS256")]
    [InlineData("none", Label = "none")]
    [InlineData("rs256", Label = "RS256 in lowercase")]
    public void Should_NameAlgorithm_When_ProviderAlgorithmIsNotAllowed(string algorithm)
    {
        Action act = () => _ = new OutsideProvider("https://provider.test", algorithm);

        act.Should().Throw<ArgumentException>().WithMessage($"*{algorithm}*");
    }

    /// <summary>A key set that names two keys alike is not written.</summary>
    [Fact(DisplayName = "E-11: refuses two keys with one ID in an exported key set")]
    public async Task Should_NameKeyId_When_ExportedKeysShareAnId()
    {
        using ECDsa first = TestKeys.NewP384();
        using ECDsa second = TestKeys.NewP384();
        using var firstKey = SigningKey.FromECDsa(first, keyId: "same-id");
        using var secondKey = SigningKey.FromECDsa(second, keyId: "same-id");

        Func<Task> act = async () =>
            await TokenKey.ExportPublicKeySetAsync([firstKey, secondKey], TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*same-id*");
    }
}
