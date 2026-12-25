using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests what one entry of a published key set must be to count. Every test first shows that the same key counts in its
/// right form.
/// </summary>
public class GuardPublishedKeyTests
{
    private const string RS256 = "RS256";

    /// <summary>Whether this machine can check the row for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>A published key holds public parts only. One private or symmetric member is enough to leave it out.</summary>
    [Theory(DisplayName = "Published key: is left out when its only private member is")]
    [InlineData("d", Label = "d")]
    [InlineData("p", Label = "p")]
    [InlineData("q", Label = "q")]
    [InlineData("dp", Label = "dp")]
    [InlineData("dq", Label = "dq")]
    [InlineData("qi", Label = "qi")]
    [InlineData("oth", Label = "oth")]
    [InlineData("k", Label = "k")]
    [InlineData("priv", Label = "priv")]
    public void Should_LeaveOutKey_When_ItHoldsOnePrivateMember(string member)
    {
        JsonObject jwk = TestKeys.PublicRsa(3072, "k2", RS256);
        ReadKeyIds(RS256, jwk).Should().Equal("k2");

        jwk[member] = member is "oth" ? new JsonArray("AQAB") : "AQAB";

        ReadKeyIds(RS256, jwk).Should().BeEmpty();
    }

    /// <summary>An ML-DSA key that is published with its seed is left out.</summary>
    [Fact(
        DisplayName = "Published key: is left out when it is an ML-DSA key with priv",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    public void Should_LeaveOutKey_When_MLDsaKeyHoldsItsSeed()
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var jwk = new JsonObject
        {
            ["kty"] = "AKP",
            ["alg"] = SigningAlgorithms.MLDsa65,
            ["kid"] = "k2",
            ["pub"] = TestKeys.Encode(key.ExportMLDsaPublicKey()),
        };
        ReadKeyIds(SigningAlgorithms.MLDsa65, jwk).Should().Equal("k2");

        jwk["priv"] = TestKeys.Encode(key.ExportMLDsaPrivateSeed());

        ReadKeyIds(SigningAlgorithms.MLDsa65, jwk).Should().BeEmpty();
    }

    /// <summary>RFC 7518 writes a modulus with the fewest bytes, so its first byte is never zero.</summary>
    [Fact(DisplayName = "Published key: is left out when its modulus starts with a zero byte")]
    public void Should_LeaveOutKey_When_ModulusStartsWithZero()
    {
        JsonObject jwk = TestKeys.PublicRsa(3072, "k2", RS256);
        ReadKeyIds(RS256, jwk).Should().Equal("k2");

        PutZeroBefore(jwk, "n");

        ReadKeyIds(RS256, jwk).Should().BeEmpty();
    }

    /// <summary>RFC 7518 gives the coordinates of each curve one length, which for P-384 is 48 bytes.</summary>
    [Fact(DisplayName = "Published key: is left out when its coordinates have the wrong length")]
    public void Should_LeaveOutKey_When_CoordinatesHaveTheWrongLength()
    {
        JsonObject jwk = TestKeys.NewPublic("k2");
        ReadKeyIds(SigningAlgorithms.ES384, jwk).Should().Equal("k2");

        PutZeroBefore(jwk, "x");
        PutZeroBefore(jwk, "y");

        ReadKeyIds(SigningAlgorithms.ES384, jwk).Should().BeEmpty();
    }

    /// <summary>An entry that cannot be read is left out alone. The other keys of the issuer still count.</summary>
    [Theory(DisplayName = "Published key: does no harm to the key beside it when")]
    [InlineData("x", "not base64url!", Label = "a part is not base64url")]
    [InlineData("D", 5, Label = "a member has the wrong JSON type")]
    public async Task Should_AcceptTokenOfOtherKey_When_OneEntryCannotBeRead(string member, object value)
    {
        using ECDsa good = TestKeys.NewP384();
        using ECDsa other = TestKeys.NewP384();
        JsonObject goodJwk = TestKeys.Public(good, "k1", "ES384");
        JsonObject otherJwk = TestKeys.Public(other, "k2", "ES384");
        (await CheckAsync(TestToken.Sign(other, "k2"), goodJwk, otherJwk)).IsValid.Should().BeTrue();

        otherJwk[member] = JsonValue.Create(value);

        (await CheckAsync(TestToken.Sign(good, "k1"), goodJwk, otherJwk)).IsValid.Should().BeTrue();
        (await CheckAsync(TestToken.Sign(other, "k2"), goodJwk, otherJwk)).IsValid.Should().BeFalse();
    }

    /// <summary>A key needs an ID to count, also when it is the only key that the issuer publishes.</summary>
    [Theory(DisplayName = "Published key: does not count when it is the only one and its ID is")]
    [InlineData(null, Label = "missing")]
    [InlineData("", Label = "empty")]
    public async Task Should_RefuseToken_When_OnlyPublishedKeyHasNoId(string? keyId)
    {
        using ECDsa key = TestKeys.NewP384();
        (await CheckAsync(TestToken.Sign(key, "k1"), TestKeys.Public(key, "k1", "ES384"))).IsValid.Should().BeTrue();

        TokenCheckResult result = await CheckAsync(TestToken.Sign(key, keyId), TestKeys.Public(key, keyId, "ES384"));

        result.IsValid.Should().BeFalse();
        result.IssuerUnavailable.Should().BeFalse("the key set itself was read");
        result.Identity.Should().BeNull();
    }

    /// <summary>Reads a key set with one entry, and gives the IDs of the keys that count.</summary>
    private static IEnumerable<string> ReadKeyIds(string algorithm, JsonObject jwk)
    {
        bool isKeySet = JwkReader.TryReadPublished(
            $$"""{"keys":[{{jwk.ToJsonString()}}]}""",
            new HashSet<string> { algorithm },
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        return keys.Keys;
    }

    private static void PutZeroBefore(JsonObject jwk, string member) =>
        jwk[member] = TestKeys.Encode([0, .. Base64Url.DecodeFromChars((string?)jwk[member])]);

    /// <summary>Checks a token of an issuer that publishes copies of the keys.</summary>
    private static async Task<TokenCheckResult> CheckAsync(string token, params JsonObject[] published)
    {
        using var issuer = new PublishedIssuer(Array.ConvertAll(published, jwk => jwk.DeepClone()));
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                BackchannelHttpHandler = issuer,
            },
            new TestClock(TestClock.s_noon));

        return await validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }
}
