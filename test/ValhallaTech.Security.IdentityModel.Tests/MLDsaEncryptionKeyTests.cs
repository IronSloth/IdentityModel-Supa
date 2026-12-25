using System;
using System.Security.Cryptography;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// An ML-DSA key can only sign. The tests use fixed keys, so they also run on a system without ML-DSA.
/// </summary>
public class MLDsaEncryptionKeyTests
{
    /// <summary>Whether this machine can check that the fixed keys are real.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>No token can be encrypted for the public key.</summary>
    /// <param name="algorithm">The algorithm of the key.</param>
    [Theory]
    [InlineData(SigningAlgorithms.MLDsa65, TestDisplayName = "Encryption keys: refuse an ML-DSA-65 key", Label = "")]
    [InlineData(SigningAlgorithms.MLDsa87, TestDisplayName = "Encryption keys: refuse an ML-DSA-87 key", Label = "")]
    public void Should_NameKeyAndAlgorithm_When_EncryptionKeyIsMLDsa(string algorithm)
    {
        var jwk = MLDsaTestKeys.Public(algorithm, "k1").ToJsonWebKey();

        Action act = () => EncryptionKey.FromJsonWebKey(jwk);

        act.Should().Throw<ArgumentException>().WithMessage($"*'k1'*'{algorithm}'*");
    }

    /// <summary>No token can be decrypted with the private key.</summary>
    /// <param name="algorithm">The algorithm of the key.</param>
    [Theory]
    [InlineData(SigningAlgorithms.MLDsa65, TestDisplayName = "Decryption keys: refuse an ML-DSA-65 key", Label = "")]
    [InlineData(SigningAlgorithms.MLDsa87, TestDisplayName = "Decryption keys: refuse an ML-DSA-87 key", Label = "")]
    public void Should_NameKeyAndAlgorithm_When_DecryptionKeyIsMLDsa(string algorithm)
    {
        var jwk = MLDsaTestKeys.Private(algorithm, "k1").ToJsonWebKey();

        Action act = () => DecryptionKey.FromJsonWebKey(jwk).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage($"*'k1'*'{algorithm}'*");
    }

    /// <summary>
    /// The control of the tests above: the library takes the same keys for signing, which it does only when both parts of a
    /// key belong together.
    /// </summary>
    /// <param name="algorithm">The algorithm of the key.</param>
    [Theory(Skip = "This machine does not support ML-DSA.", SkipUnless = nameof(IsMLDsaSupported))]
    [InlineData(SigningAlgorithms.MLDsa65, TestDisplayName = "Signing keys: take the fixed ML-DSA-65 key", Label = "")]
    [InlineData(SigningAlgorithms.MLDsa87, TestDisplayName = "Signing keys: take the fixed ML-DSA-87 key", Label = "")]
    public void Should_TakeTheKey_When_ItIsForSigning(string algorithm)
    {
        using var key = SigningKey.FromJsonWebKey(MLDsaTestKeys.Private(algorithm, "k1").ToJsonWebKey());

        key.Algorithm.Should().Be(algorithm);
    }
}
