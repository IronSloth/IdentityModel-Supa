using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the rule of RFC 7518 section 4.6.2 that <c>apu</c> and <c>apv</c> are distinct when they are used.</summary>
public class EncryptedTokenPartyTests
{
    /// <summary>
    /// Both tokens are made with the values of their own header, so nothing but the equal values can be wrong. The one with
    /// distinct values opens, so its error is that of the text inside.
    /// </summary>
    [Theory(DisplayName = "Encrypted token: refuses an apu and an apv with one value")]
    [InlineData("Alice", Label = "that is a name")]
    [InlineData("", Label = "that is empty")]
    public async Task Should_RefuseTheToken_When_BothPartiesAreEqual(string party)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            DecryptionKeys = { decryptionKey },
        });

        TokenCheckResult distinct = await CheckAsync(validator, Seal(key, party, "Bob"));
        TokenCheckResult equal = await CheckAsync(validator, Seal(key, party, party));

        distinct.Error.Should().NotBe("The token could not be decrypted.", "a token with distinct values is the control");
        equal.IsValid.Should().BeFalse();
        equal.Error.Should().Be("The token could not be decrypted.");
    }

    private static Task<TokenCheckResult> CheckAsync(TokenValidator validator, string token) =>
        validator.CheckAsync(token, TestContext.Current.CancellationToken);

    /// <summary>Encrypts a text for a key with both values, in the header and in the key derivation.</summary>
    private static string Seal(ECDiffieHellman recipient, string partyU, string partyV)
    {
        using ECDiffieHellman sender = TestEncryption.NewP384();
        using ECDiffieHellmanPublicKey recipientKey = recipient.PublicKey;
        byte[] partyUInfo = Encoding.ASCII.GetBytes(partyU);
        byte[] partyVInfo = Encoding.ASCII.GetBytes(partyV);
        byte[] wrappingKey = sender.DeriveKeyFromHash(
            recipientKey,
            HashAlgorithmName.SHA256,
            [0, 0, 0, 1],
            [
                0, 0, 0, 14, .. "ECDH-ES+A256KW"u8,
                0, 0, 0, (byte)partyUInfo.Length, .. partyUInfo,
                0, 0, 0, (byte)partyVInfo.Length, .. partyVInfo,
                0, 0, 1, 0,
            ]);
        string header = TestToken.Encode(
            $$"""
            {"alg":"ECDH-ES+A256KW","enc":"A256GCM","kid":"enc-1","cty":"JWT",
             "epk":{{TestEncryption.WriteEpk(sender).ToJsonString()}},
             "apu":"{{TestKeys.Encode(partyUInfo)}}","apv":"{{TestKeys.Encode(partyVInfo)}}"}
            """);
        byte[] contentKey = RandomNumberGenerator.GetBytes(32);
        byte[] iv = RandomNumberGenerator.GetBytes(12);
        byte[] plain = "the text inside"u8.ToArray();
        byte[] encrypted = new byte[plain.Length];
        byte[] tag = new byte[16];
        using var gcm = new AesGcm(contentKey, tag.Length);
        gcm.Encrypt(iv, plain, encrypted, tag, Encoding.ASCII.GetBytes(header));

        return string.Join(
            '.',
            header,
            TestKeys.Encode(TestEncryption.Wrap(wrappingKey, contentKey)),
            TestKeys.Encode(iv),
            TestKeys.Encode(encrypted),
            TestKeys.Encode(tag));
    }
}
