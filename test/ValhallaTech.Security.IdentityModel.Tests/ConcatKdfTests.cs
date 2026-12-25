using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="ConcatKdf"/>.</summary>
public class ConcatKdfTests
{
    /// <summary>Both sides of the example in RFC 7518 Appendix C derive the key that the RFC prints.</summary>
    [Theory(DisplayName = "ConcatKdf: derives the key of RFC 7518 Appendix C")]
    [InlineData(true, Label = "with the sender's private key")]
    [InlineData(false, Label = "with the receiver's private key")]
    public void Should_DeriveThePublishedKey_When_InputIsTheExampleOfTheRfc(bool isSender)
    {
        using ECDiffieHellman alice = ImportP256(
            "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
            "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps",
            "0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo");
        using ECDiffieHellman bob = ImportP256(
            "weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ",
            "e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck",
            "VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw");
        (ECDiffieHellman own, ECDiffieHellman other) = isSender ? (alice, bob) : (bob, alice);
        using ECDiffieHellmanPublicKey otherKey = other.PublicKey;

        byte[] key = ConcatKdf.DeriveKey(own, otherKey, "A128GCM", "Alice"u8, "Bob"u8, 16);

        TestKeys.Encode(key).Should().Be("VqqN6vgjbSBcIijNcacQGg");
    }

    /// <summary>
    /// The 32 bytes for a P-384 key are one SHA-256 hash of the round number, the secret, the names and the length. The
    /// key is asked for one key agreement.
    /// </summary>
    [Theory(DisplayName = "ConcatKdf: derives 32 bytes with one key agreement")]
    [InlineData("", "", Label = "without apu and apv")]
    [InlineData("Alice", "", Label = "with apu")]
    [InlineData("", "Bob", Label = "with apv")]
    [InlineData("Alice", "Bob", Label = "with apu and apv")]
    public void Should_HashTheSecretWithTheNames_When_KeyIsOnP384(string partyU, string partyV)
    {
        using var own = new CountingKey(TestEncryption.NewP384());
        using ECDiffieHellman other = TestEncryption.NewP384();
        using ECDiffieHellmanPublicKey ownPublicKey = own.PublicKey;
        using ECDiffieHellmanPublicKey otherPublicKey = other.PublicKey;
        byte[] secret = other.DeriveRawSecretAgreement(ownPublicKey);
        byte[] expected = SHA256.HashData(
        [
            0, 0, 0, 1,
            .. secret,
            0, 0, 0, 14, .. "ECDH-ES+A256KW"u8,
            0, 0, 0, (byte)partyU.Length, .. Encoding.ASCII.GetBytes(partyU),
            0, 0, 0, (byte)partyV.Length, .. Encoding.ASCII.GetBytes(partyV),
            0, 0, 1, 0,
        ]);

        byte[] key = ConcatKdf.DeriveKey(
            own,
            otherPublicKey,
            "ECDH-ES+A256KW",
            Encoding.ASCII.GetBytes(partyU),
            Encoding.ASCII.GetBytes(partyV),
            32);

        key.Should().Equal(expected);
        own.Agreements.Should().Be(1);
    }

    private static ECDiffieHellman ImportP256(string x, string y, string d) => ECDiffieHellman.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256,
        Q = { X = Base64Url.DecodeFromChars(x), Y = Base64Url.DecodeFromChars(y) },
        D = Base64Url.DecodeFromChars(d),
    });
}
