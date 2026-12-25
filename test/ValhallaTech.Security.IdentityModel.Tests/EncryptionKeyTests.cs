using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Unit tests of <see cref="EncryptionKey"/> and of <see cref="TokenCreator.CreateEncryptedAsync"/> (rows E-11 and E-17 of
/// the plan's table, and what their documentation says).
/// </summary>
public class EncryptionKeyTests
{
    /// <summary>What an error says about a key whose ID is empty, so that there is no ID to name.</summary>
    private const string NamesTheKey = @"(?i)key|\bkid\b";

    /// <summary>Changes that make a right public JSON Web Key wrong.</summary>
    private static readonly Dictionary<string, Action<JsonObject>> s_wrongKeys = new()
    {
        ["without alg"] = jwk => jwk.Remove("alg"),
        ["with use sig"] = jwk => jwk["use"] = "sig",
        ["whose key_ops leave out deriveKey and deriveBits"] = jwk => jwk["key_ops"] = new JsonArray("wrapKey"),
        ["whose point is not on the curve"] = jwk => jwk["y"] = jwk["x"]?.DeepClone(),
        ["without y"] = jwk => jwk.Remove("y"),
    };

    /// <summary>One row for each wrong key.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>A recipient's key never needs its private part, so a key that has one was sent by mistake.</summary>
    [Fact(DisplayName = "E-17: refuses a recipient key that holds a private part")]
    public void Should_NameKeyId_When_RecipientKeyHoldsAPrivatePart()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        Action control = () => EncryptionKey.FromJsonWebKey(TestEncryption.Public(pair, "enc-1").ToJsonWebKey());
        control.Should().NotThrow("the same key without its private part is the control");

        Action act = () => EncryptionKey.FromJsonWebKey(TestEncryption.Private(pair, "enc-1").ToJsonWebKey());

        act.Should().Throw<ArgumentException>().WithMessage("*enc-1*");
    }

    /// <summary>A key object cannot get an empty ID, or one that is not valid Unicode text.</summary>
    [Theory(DisplayName = "E-11: refuses for a recipient key object")]
    [InlineData(false, Label = "an empty ID")]
    [InlineData(true, Label = "an ID with half of a surrogate pair")]
    public void Should_NameKeyId_When_IdOfObjectIsWrong(bool isHalfPair)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        using ECDiffieHellmanPublicKey key = pair.PublicKey;

        Action act = () => EncryptionKey.FromECDiffieHellman(key, WrongId(isHalfPair));

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>A JSON Web Key cannot have such an ID either.</summary>
    [Theory(DisplayName = "E-11: refuses for a recipient JSON Web Key")]
    [InlineData(false, Label = "an empty ID")]
    [InlineData(true, Label = "an ID with half of a surrogate pair")]
    public void Should_NameKeyId_When_IdOfJsonWebKeyIsWrong(bool isHalfPair)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        var jwk = TestEncryption.Public(pair, "enc-1").ToJsonWebKey();
        jwk.Kid = WrongId(isHalfPair);

        Action act = () => EncryptionKey.FromJsonWebKey(jwk);

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex(NamesTheKey);
    }

    /// <summary>A public JSON Web Key must be a P-384 key that says it is for the house key wrap.</summary>
    [Theory(DisplayName = "EncryptionKey: refuses a JSON Web Key")]
    [MemberData(nameof(WrongKeys))]
    public void Should_NameKey_When_JsonWebKeyIsWrong(string name)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        foreach (string operation in new[] { "deriveKey", "deriveBits" })
        {
            Action control = () => EncryptionKey.FromJsonWebKey(
                TestEncryption.Public(pair, "enc-1").With("key_ops", new JsonArray(operation)).ToJsonWebKey());
            control.Should().NotThrow("a right key with key_ops {0} is the control", operation);
        }

        JsonObject jwk = TestEncryption.Public(pair, "enc-1");
        s_wrongKeys[name](jwk);

        Action act = () => EncryptionKey.FromJsonWebKey(jwk.ToJsonWebKey());

        act.Should().Throw<ArgumentException>().WithMessage("*enc-1*");
    }

    /// <summary>A curve of the right size is not enough.</summary>
    [Fact(DisplayName = "EncryptionKey: refuses a key object on another curve of 384 bits")]
    public void Should_NameCurve_When_OtherCurveHasTheSameSize()
    {
        using var pair = ECDiffieHellman.Create(ECCurve.NamedCurves.brainpoolP384r1);
        using ECDiffieHellmanPublicKey key = pair.PublicKey;

        Action act = () => EncryptionKey.FromECDiffieHellman(key);

        act.Should().Throw<ArgumentException>().WithMessage("*P-384*");
    }

    /// <summary>
    /// The token names the recipient's key by its RFC 7638 thumbprint when the app gives no ID. The app's own key object is
    /// disposed before the token is made, because the library copied it.
    /// </summary>
    [Theory(DisplayName = "EncryptionKey: names the key by its thumbprint after the app disposed its own object")]
    [InlineData(false, Label = "from a key object")]
    [InlineData(true, Label = "from a JSON Web Key")]
    public async Task Should_NameTheKeyByItsThumbprint_When_NoIdIsGiven(bool isJsonWebKey)
    {
        ECDiffieHellman pair = TestEncryption.NewP384();
        ECDiffieHellmanPublicKey key = pair.PublicKey;
        string thumbprint = TestEncryption.ThumbprintOf(pair);
        EncryptionKey recipient = isJsonWebKey
            ? EncryptionKey.FromJsonWebKey(TestEncryption.Public(pair, null).ToJsonWebKey())
            : EncryptionKey.FromECDiffieHellman(key);
        key.Dispose();
        pair.Dispose();

        string token = await MakeTokenAsync(recipient, TestContext.Current.CancellationToken);

        string? keyId = JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[0]))?["kid"]?.GetValue<string>();
        keyId.Should().Be(thumbprint);
    }

    /// <summary>The rules for a signed token also apply to one that is encrypted afterwards.</summary>
    [Fact(DisplayName = "Encrypted token making: needs an audience as a signed token does")]
    public async Task Should_NameAudience_When_AudienceIsMissing()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        var recipient = EncryptionKey.FromJsonWebKey(TestEncryption.Public(pair, "enc-1").ToJsonWebKey());

        Func<Task<string>> act = () => MakeTokenAsync(recipient, TestContext.Current.CancellationToken, audience: null);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*{nameof(TokenDescription.Audience)} is required*");
    }

    /// <summary>A canceled call makes no token.</summary>
    [Fact(DisplayName = "Encrypted token making: makes no token when it was canceled")]
    public async Task Should_ThrowOperationCanceled_When_CallIsCanceled()
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        var recipient = EncryptionKey.FromJsonWebKey(TestEncryption.Public(pair, "enc-1").ToJsonWebKey());

        Func<Task<string>> act = () => MakeTokenAsync(recipient, new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>A label cannot hold half of a surrogate pair, so the rows name the ID instead.</summary>
    private static string WrongId(bool isHalfPair) => isHalfPair ? "enc-\ud800" : string.Empty;

    private static async Task<string> MakeTokenAsync(
        EncryptionKey recipient,
        CancellationToken ct,
        string? audience = TestToken.Audience)
    {
        using var signingKey = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = signingKey });

        return await creator.CreateEncryptedAsync(new TokenDescription { Audience = audience }, recipient, ct);
    }
}
