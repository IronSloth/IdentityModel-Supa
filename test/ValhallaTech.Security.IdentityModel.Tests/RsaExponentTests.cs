using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the public exponent of an outside provider's RSA key. FIPS 186-5 requires an odd number above 2^16 and below 2^256.
/// </summary>
public class RsaExponentTests
{
    private const string KeyId = "p1";
    private const string Algorithm = "RS256";

    private static readonly HashSet<string> s_algorithms = [Algorithm];

    /// <summary>What comes before a SHA-256 hash in a signature, as RFC 8017 section 9.2 lists it.</summary>
    private static readonly byte[] s_hashPrefix = Convert.FromHexString("3031300d060960864801650304020105000420");

    /// <summary>Exponents that are not allowed.</summary>
    private static readonly Dictionary<string, BigInteger> s_notAllowed = new()
    {
        ["0"] = 0,
        ["1"] = 1,
        ["3"] = 3,
        ["65535"] = 65535,
        ["65536"] = 65536,
        ["65538"] = 65538,
        ["2^256 + 1"] = BigInteger.Pow(2, 256) + 1,
    };

    /// <summary>One row for each exponent that is not allowed.</summary>
    public static IEnumerable<TheoryDataRow<string>> NotAllowed => TestRows.Named(s_notAllowed.Keys);

    /// <summary>A key that the app gave stops the setup, and the error names the key.</summary>
    [Theory(DisplayName = "JwkReader: refuses a given RSA key with the exponent")]
    [MemberData(nameof(NotAllowed))]
    public void Should_NameKey_When_AppGivesAKeyWithThisExponent(string exponent)
    {
        JsonWebKey[] keys = [NewKey(s_notAllowed[exponent]).ToJsonWebKey()];

        bool isRead = JwkReader.TryReadGiven(keys, s_algorithms, out IReadOnlyDictionary<string, IssuerKey> read, out string? error);

        isRead.Should().BeFalse();
        read.Should().BeEmpty();
        error.Should().Contain($"'{KeyId}'").And.Contain("exponent");
    }

    /// <summary>A published key is left out, and the other keys of the set still count.</summary>
    [Theory(DisplayName = "JwkReader: leaves out a published RSA key with the exponent")]
    [MemberData(nameof(NotAllowed))]
    public void Should_LeaveOutKey_When_IssuerPublishesAKeyWithThisExponent(string exponent)
    {
        JsonObject good = TestKeys.PublicRsa(3072, "good", Algorithm);
        string keySet = new JsonObject { ["keys"] = new JsonArray(NewKey(s_notAllowed[exponent]), good) }.ToJsonString();

        bool isRead = JwkReader.TryReadPublished(keySet, s_algorithms, out IReadOnlyDictionary<string, IssuerKey> read);

        isRead.Should().BeTrue();
        read.Keys.Should().Equal("good");
    }

    /// <summary>The smallest allowed exponent is the one that almost every RSA key has.</summary>
    [Fact(DisplayName = "JwkReader: reads an RSA key with the exponent 65537 on both routes")]
    public void Should_ReadKey_When_ExponentIs65537()
    {
        JsonObject key = NewKey(65537);

        JwkReader.TryReadGiven([key.ToJsonWebKey()], s_algorithms, out IReadOnlyDictionary<string, IssuerKey> given, out _);
        JwkReader.TryReadPublished(
            new JsonObject { ["keys"] = new JsonArray(key) }.ToJsonString(),
            s_algorithms,
            out IReadOnlyDictionary<string, IssuerKey> published);

        given.Keys.Should().Equal(KeyId);
        published.Keys.Should().Equal(KeyId);
    }

    /// <summary>
    /// A token counts only when the provider's private key signed it. The control has such a signature, and the published
    /// key then has the exponent 65537.
    /// </summary>
    [Fact(DisplayName = "TokenValidator: refuses a token whose signature is only the padded hash when the exponent is 1")]
    public async Task Should_RefuseToken_When_SignatureIsOnlyThePaddedHash()
    {
        using RSA key = ImportPrivateKey();
        string content = NewContent();
        string signed = $"{content}.{TestKeys.Encode(key.SignData(Encoding.ASCII.GetBytes(content), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
        TokenCheckResult control = await CheckAsync(NewKey(65537), signed);
        control.IsValid.Should().BeTrue("the private key signed the token ({0})", control.Error);

        TokenCheckResult result = await CheckAsync(NewKey(1), $"{content}.{TestKeys.Encode(PadHash(content))}");

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
    }

    private static JsonObject NewKey(BigInteger exponent) =>
        TestKeys.PublicRsa(3072, KeyId, Algorithm)
            .With("e", TestKeys.Encode(exponent.ToByteArray(isUnsigned: true, isBigEndian: true)));

    private static RSA ImportPrivateKey()
    {
        var jwk = TestKeys.PrivateRsa(3072, KeyId, Algorithm).ToJsonWebKey();
        return RSA.Create(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(jwk.N),
            Exponent = Base64UrlEncoder.DecodeBytes(jwk.E),
            D = Base64UrlEncoder.DecodeBytes(jwk.D),
            P = Base64UrlEncoder.DecodeBytes(jwk.P),
            Q = Base64UrlEncoder.DecodeBytes(jwk.Q),
            DP = Base64UrlEncoder.DecodeBytes(jwk.DP),
            DQ = Base64UrlEncoder.DecodeBytes(jwk.DQ),
            InverseQ = Base64UrlEncoder.DecodeBytes(jwk.QI),
        });
    }

    /// <summary>Checks a token of an outside provider that publishes one key.</summary>
    private static Task<TokenCheckResult> CheckAsync(JsonObject publishedKey, string token)
    {
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = "https://main.test",
                Audience = TestToken.Audience,
                OutsideProviders = { new OutsideProvider(TestToken.Issuer, Algorithm) },
                BackchannelHttpHandler = new PublishedIssuer(publishedKey),
            },
            new TestClock(TestClock.s_noon));

        return validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }

    private static string NewContent()
    {
        long now = TestClock.s_noon.ToUnixTimeSeconds();
        string header = $$"""{"alg":"{{Algorithm}}","kid":"{{KeyId}}","typ":"at+jwt"}""";
        string claims = $$"""{"iss":"{{TestToken.Issuer}}","aud":"{{TestToken.Audience}}","sub":"user-1","iat":{{now}},"exp":{{now + 600}}}""";

        return $"{TestToken.Encode(header)}.{TestToken.Encode(claims)}";
    }

    /// <summary>Pads the hash of a text to 3072 bits, as RFC 8017 section 9.2 describes it.</summary>
    private static byte[] PadHash(string content)
    {
        byte[] end = [0, .. s_hashPrefix, .. SHA256.HashData(Encoding.ASCII.GetBytes(content))];
        return [0, 1, .. Enumerable.Repeat((byte)0xFF, 384 - 2 - end.Length), .. end];
    }
}
