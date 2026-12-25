using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Unit tests of <see cref="DecryptionKey"/> (rows E-11 and E-17 of the plan's table, and what its documentation says).
/// </summary>
public class DecryptionKeyTests
{
    /// <summary>What an error says about a key whose ID is empty, so that there is no ID to name.</summary>
    private const string NamesTheKey = @"(?i)key|\bkid\b";

    /// <summary>Changes that make a right private JSON Web Key wrong.</summary>
    private static readonly Dictionary<string, Action<JsonObject>> s_wrongKeys = new()
    {
        ["without alg"] = jwk => jwk.Remove("alg"),
        ["with alg ECDH-ES"] = jwk => jwk["alg"] = "ECDH-ES",
        ["with use sig"] = jwk => jwk["use"] = "sig",
        ["whose key_ops leave out deriveKey and deriveBits"] = jwk => jwk["key_ops"] = new JsonArray("unwrapKey"),
        ["whose private part has the wrong length"] = jwk => jwk["d"] = "AQ",
        ["whose parts do not belong together"] = jwk =>
        {
            using ECDiffieHellman other = TestEncryption.NewP384();
            jwk["d"] = TestEncryption.Private(other, null)["d"]?.DeepClone();
        },
        ["whose point is not on the curve"] = jwk => jwk["y"] = jwk["x"]?.DeepClone(),
        ["on P-256"] = jwk =>
        {
            using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            foreach ((string name, JsonNode? value) in TestEncryption.Private(other, null))
            {
                jwk[name] = value?.DeepClone();
            }
        },
    };

    /// <summary>One row for each wrong key.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>A new key counts for the house key wrap, and its ID is its RFC 7638 thumbprint.</summary>
    [Fact(DisplayName = "DecryptionKey: has the house algorithm and its thumbprint as key ID")]
    public void Should_HaveThumbprintAsKeyId_When_NoIdIsGiven()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();

        using var fromObject = DecryptionKey.FromECDiffieHellman(pair);
        using var fromJwk = DecryptionKey.FromJsonWebKey(TestEncryption.Private(pair, null).ToJsonWebKey());

        foreach (DecryptionKey key in new[] { fromObject, fromJwk })
        {
            key.Algorithm.Should().Be(TestEncryption.Algorithm);
            key.KeyId.Should().Be(TestEncryption.ThumbprintOf(pair));
        }
    }

    /// <summary>A public key object cannot open anything.</summary>
    [Fact(DisplayName = "E-11: refuses a decryption key object without its private part")]
    public void Should_NameKey_When_ObjectHasNoPrivatePart()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        using var publicOnly = ECDiffieHellman.Create(pair.ExportParameters(includePrivateParameters: false));

        Action act = () => DecryptionKey.FromECDiffieHellman(publicOnly, "public-key").Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*public-key*");
    }

    /// <summary>A JSON Web Key that holds only the public key cannot open anything either.</summary>
    [Fact(DisplayName = "E-11: refuses a JSON Web Key for decryption without its private part")]
    public void Should_NameKey_When_JsonWebKeyHasNoPrivatePart()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();

        Action act = () => DecryptionKey.FromJsonWebKey(TestEncryption.Public(pair, "public-key").ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*public-key*");
    }

    /// <summary>A key object cannot get an empty ID, or one that is not valid Unicode text.</summary>
    [Theory(DisplayName = "E-11: refuses for a decryption key object")]
    [InlineData(false, Label = "an empty ID")]
    [InlineData(true, Label = "an ID with half of a surrogate pair")]
    public void Should_NameKeyId_When_IdOfObjectIsWrong(bool isHalfPair)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();

        Action act = () => DecryptionKey.FromECDiffieHellman(key, WrongId(isHalfPair)).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>A JSON Web Key cannot have such an ID either.</summary>
    [Theory(DisplayName = "E-11: refuses for a private JSON Web Key")]
    [InlineData(false, Label = "an empty ID")]
    [InlineData(true, Label = "an ID with half of a surrogate pair")]
    public void Should_NameKeyId_When_IdOfJsonWebKeyIsWrong(bool isHalfPair)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        var jwk = TestEncryption.Private(key, "enc-1").ToJsonWebKey();
        jwk.Kid = WrongId(isHalfPair);

        Action act = () => DecryptionKey.FromJsonWebKey(jwk).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>A private JSON Web Key must be a whole P-384 key that says it is for the house key wrap.</summary>
    [Theory(DisplayName = "DecryptionKey: refuses a JSON Web Key")]
    [MemberData(nameof(WrongKeys))]
    public void Should_NameKey_When_JsonWebKeyIsWrong(string name)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        JsonObject jwk = TestEncryption.Private(pair, "enc-1");
        foreach (string operation in new[] { "deriveKey", "deriveBits" })
        {
            Action control = () => DecryptionKey
                .FromJsonWebKey(TestEncryption.Private(pair, "enc-1").With("key_ops", new JsonArray(operation)).ToJsonWebKey())
                .Dispose();
            control.Should().NotThrow("a right key with key_ops {0} is the control", operation);
        }

        s_wrongKeys[name](jwk);

        Action act = () => DecryptionKey.FromJsonWebKey(jwk.ToJsonWebKey()).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*enc-1*");
    }

    /// <summary>A curve of the right size is not enough.</summary>
    [Fact(DisplayName = "DecryptionKey: refuses a key object on another curve of 384 bits")]
    public void Should_NameCurve_When_OtherCurveHasTheSameSize()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.brainpoolP384r1);

        Action act = () => DecryptionKey.FromECDiffieHellman(key).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*P-384*");
    }

    /// <summary>A validator cannot tell two keys with one ID apart.</summary>
    [Fact(DisplayName = "E-17: refuses two decryption keys with one ID")]
    public void Should_NameKeyId_When_TwoDecryptionKeysShareAnId()
    {
        using ECDiffieHellman first = TestEncryption.NewP384();
        using ECDiffieHellman second = TestEncryption.NewP384();
        using var firstKey = DecryptionKey.FromECDiffieHellman(first, "same-id");
        using var secondKey = DecryptionKey.FromECDiffieHellman(second, "same-id");
        using var otherKey = DecryptionKey.FromECDiffieHellman(second, "other-id");
        Action control = () => MakeValidator(firstKey, otherKey);
        control.Should().NotThrow("two keys with two IDs are the control");

        Action act = () => MakeValidator(firstKey, secondKey);

        act.Should().Throw<ArgumentException>().WithMessage("*same-id*");
    }

    /// <summary>A key set that names two keys alike is not written.</summary>
    [Fact(DisplayName = "E-11: refuses two decryption keys with one ID in an exported key set")]
    public async Task Should_NameKeyId_When_ExportedKeysShareAnId()
    {
        using ECDiffieHellman first = TestEncryption.NewP384();
        using ECDiffieHellman second = TestEncryption.NewP384();
        using var firstKey = DecryptionKey.FromECDiffieHellman(first, "same-id");
        using var secondKey = DecryptionKey.FromECDiffieHellman(second, "same-id");

        Func<Task> act = async () =>
            await TokenKey.ExportPublicKeySetAsync([firstKey, secondKey], TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*same-id*");
    }

    /// <summary>The app disposes its own key object. The library only stops using it.</summary>
    [Fact(DisplayName = "DecryptionKey: leaves the app's key object usable when it is disposed")]
    public void Should_LeaveKeyUsable_When_DecryptionKeyIsDisposed()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        ShouldOpenATokenWith(pair);

        ShouldOpenATokenWith(pair);
    }

    /// <summary>Takes the key, opens a token with it, and disposes what the library made of it.</summary>
    private static void ShouldOpenATokenWith(ECDiffieHellman pair)
    {
        using var key = DecryptionKey.FromECDiffieHellman(pair, "enc-1");
        TokenFormCheck.TryRead(TestEncryption.Seal(pair, "enc-1", "inside"), out TokenForm? form, out _).Should().BeTrue();

        new EncryptedTokenReader([key]).TryOpen(form!, out string? content); // Not null when the form is right.

        content.Should().Be("inside");
    }

    /// <summary>A label cannot hold half of a surrogate pair, so the rows name the ID instead.</summary>
    private static string WrongId(bool isHalfPair) => isHalfPair ? "enc-\ud800" : string.Empty;

    private static TokenValidator MakeValidator(params DecryptionKey[] keys)
    {
        var options = new TokenValidatorOptions { Issuer = TestToken.Issuer, Audience = TestToken.Audience };
        foreach (DecryptionKey key in keys)
        {
            options.DecryptionKeys.Add(key);
        }

        return new TokenValidator(options);
    }
}
