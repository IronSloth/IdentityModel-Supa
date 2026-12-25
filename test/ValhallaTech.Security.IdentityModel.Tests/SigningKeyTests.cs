using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="SigningKey"/> for what the tests of the acceptance criteria do not cover.</summary>
public class SigningKeyTests
{
    /// <summary>Whether this machine can check the rows for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>A curve of the right size is not enough.</summary>
    [Fact(DisplayName = "SigningKey: refuses an ECDSA key on another curve of 384 bits")]
    public void Should_NameCurve_When_OtherCurveHasTheSameSize()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.brainpoolP384r1);

        Action act = () => SigningKey.FromECDsa(key).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*P-384*");
    }

    /// <summary>The app disposes its own key object. The library only stops using it.</summary>
    [Fact(DisplayName = "SigningKey: leaves the app's key object usable when it is disposed")]
    public void Should_LeaveKeyUsable_When_SigningKeyIsDisposed()
    {
        using ECDsa key = TestKeys.NewP384();

        SigningKey.FromECDsa(key).Dispose();

        key.SignData([1], HashAlgorithmName.SHA384).Should().HaveCount(96);
    }

    /// <summary>Two objects from the same parts have the same ID, and do not depend on each other.</summary>
    [Fact(DisplayName = "SigningKey: signs after another object of the same key is disposed")]
    public async Task Should_Sign_When_OtherObjectOfTheSameKeyIsDisposed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using ECDsa pair = TestKeys.NewP384();
        JsonObject jwk = TestKeys.Private(pair, null, SigningAlgorithms.ES384);
        byte[] data = [1];
        var first = SigningKey.FromJsonWebKey(jwk.ToJsonWebKey());
        await first.SignAsync(data, ct);
        first.Dispose();

        using var second = SigningKey.FromJsonWebKey(jwk.ToJsonWebKey());
        byte[] signature = await second.SignAsync(data, ct);

        second.KeyId.Should().Be(first.KeyId);
        pair.VerifyData(data, signature, HashAlgorithmName.SHA384).Should().BeTrue();
    }

    /// <summary>A private JSON Web Key says itself what it is for.</summary>
    [Theory(DisplayName = "SigningKey: refuses a JSON Web Key")]
    [InlineData("alg", null, Label = "without alg")]
    [InlineData("key_ops", "verify", Label = "whose key_ops leave out sign")]
    [InlineData("d", "AQ", Label = "whose private part has the wrong length")]
    public void Should_NameKey_When_JsonWebKeyIsNotForSigning(string member, string? value)
    {
        using ECDsa pair = TestKeys.NewP384();
        JsonObject jwk = TestKeys.Private(pair, "k1", SigningAlgorithms.ES384);
        SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();
        jwk[member] = member == "key_ops" ? new JsonArray(value) : value;

        Action act = () => SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*k1*");
    }

    /// <summary>Both parts of a key must belong together, for an EC key.</summary>
    [Fact(DisplayName = "SigningKey: refuses an EC key whose parts do not belong together")]
    public void Should_NameKey_When_EcPartsDoNotBelongTogether()
    {
        using ECDsa pair = TestKeys.NewP384();
        using ECDsa other = TestKeys.NewP384();
        JsonObject jwk = TestKeys.Public(other, "k1", SigningAlgorithms.ES384)
            .With("d", TestKeys.Private(pair, "k1", null)["d"]?.DeepClone());

        Action act = () => SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*k1*");
    }

    /// <summary>Both parts of a key must belong together, for an ML-DSA key.</summary>
    [Fact(
        DisplayName = "SigningKey: refuses an ML-DSA key whose parts do not belong together",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    public void Should_NameKey_When_MLDsaPartsDoNotBelongTogether()
    {
        JsonObject jwk = TestKeys.Random("AKP", "k1", SigningAlgorithms.MLDsa65, ("pub", 1952), ("priv", 32));

        Action act = () => SigningKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*k1*");
    }

    /// <summary>RFC 9964 requires <c>alg</c> for this kind of key, so the key set reader leaves out a key without it.</summary>
    [Fact(
        DisplayName = "JwkReader: leaves out an ML-DSA key without alg",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    public void Should_LeaveOutKey_When_MLDsaKeyHasNoAlg()
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        JsonObject jwk = TestKeys.Random("AKP", "k1", null).With("pub", TestKeys.Encode(key.ExportMLDsaPublicKey()));

        bool isRead = JwkReader.TryReadGiven(
            [jwk.ToJsonWebKey()],
            new HashSet<string> { SigningAlgorithms.MLDsa65 },
            out _,
            out string? error);

        isRead.Should().BeFalse();
        error.Should().Contain("k1");
    }
}
