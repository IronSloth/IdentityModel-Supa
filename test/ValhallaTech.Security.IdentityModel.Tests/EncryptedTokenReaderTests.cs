using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="EncryptedTokenReader"/>.</summary>
public class EncryptedTokenReaderTests
{
    private const string Content = "the text inside";

    /// <summary>The key encryption key of the examples in RFC 3394 section 4 that have one of 256 bits.</summary>
    private static readonly byte[] s_wrappingKey =
        Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

    /// <summary>The key data of RFC 3394 section 4.6.</summary>
    private static readonly byte[] s_contentKey =
        Convert.FromHexString("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");

    /// <summary>The ciphertext of RFC 3394 section 4.6.</summary>
    private static readonly byte[] s_wrappedKey = Convert.FromHexString(
        "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");

    /// <summary>Wraps that do not give a content key of 32 bytes.</summary>
    private static readonly Dictionary<string, byte[]> s_badWraps = new()
    {
        ["one bit changed"] = [(byte)(s_wrappedKey[0] ^ 1), .. s_wrappedKey[1..]],
        ["a right key of 16 bytes from RFC 3394 section 4.3"] =
            Convert.FromHexString("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"),
        ["a right key of 40 bytes"] = TestEncryption.Wrap(s_wrappingKey, [.. s_contentKey, .. new byte[8]]),
        ["39 bytes"] = s_wrappedKey[..^1],
        ["8 bytes"] = s_wrappedKey[..8],
        ["no bytes"] = [],
    };

    /// <summary>Changes of the header alone. No key is needed to refuse them.</summary>
    private static readonly Dictionary<string, Action<JsonObject>> s_wrongHeaders = new()
    {
        ["no alg"] = header => header.Remove("alg"),
        ["alg ECDH-ES"] = header => header["alg"] = "ECDH-ES",
        ["alg in lowercase"] = header => header["alg"] = "ecdh-es+a256kw",
        ["alg that is a number"] = header => header["alg"] = 1,
        ["no enc"] = header => header.Remove("enc"),
        ["enc A128GCM"] = header => header["enc"] = "A128GCM",
        ["enc that is a list"] = header => header["enc"] = new JsonArray("A256GCM"),
        ["no cty"] = header => header.Remove("cty"),
        ["cty that is a number"] = header => header["cty"] = 1,
        ["no kid"] = header => header.Remove("kid"),
        ["kid that is null"] = header => header["kid"] = null,
        ["kid that is a number"] = header => header["kid"] = 1,
        ["kid in uppercase"] = header => header["kid"] = "ENC-1",
        ["no epk"] = header => header.Remove("epk"),
        ["epk that is a text"] = header => header["epk"] = "epk",
        ["epk with a private part"] = header => header["epk"]?["d"] = TestKeys.Encode(new byte[48]),
    };

    /// <summary>Changes of one encoded part after the token was made.</summary>
    private static readonly Dictionary<string, (int Part, Func<string, string> Change)> s_wrongParts = new()
    {
        ["no encrypted key"] = (1, _ => string.Empty),
        ["an encrypted key that is not base64url"] = (1, _ => "A"),
        ["no IV"] = (2, _ => string.Empty),
        ["an IV of 16 bytes"] = (2, iv => iv + "AAAAAA"),
        ["an IV that is not base64url"] = (2, _ => "A"),
        ["no ciphertext"] = (3, _ => string.Empty),
        ["a ciphertext that is not base64url"] = (3, _ => "A"),
        ["no tag"] = (4, _ => string.Empty),
        ["a tag cut to 12 bytes"] = (4, tag => tag[..16]),
        ["a tag of 18 bytes"] = (4, tag => TestKeys.Encode([.. Base64Url.DecodeFromChars(tag), 0, 0])),
        ["a tag that is not base64url"] = (4, _ => "A"),
    };

    /// <summary>One row for each bad wrap.</summary>
    public static IEnumerable<TheoryDataRow<string>> BadWraps => TestRows.Named(s_badWraps.Keys);

    /// <summary>One row for each wrong header.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongHeaders => TestRows.Named(s_wrongHeaders.Keys);

    /// <summary>One row for each wrong part.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongParts => TestRows.Named(s_wrongParts.Keys);

    /// <summary>The example of RFC 3394 for a key of 256 bits gives the key that the RFC prints.</summary>
    [Fact(DisplayName = "EncryptedTokenReader: unwraps the key of RFC 3394 section 4.6")]
    public void Should_GiveThePublishedKey_When_WrapIsTheExampleOfTheRfc()
    {
        byte[] key = EncryptedTokenReader.UnwrapContentKey(s_wrappingKey, s_wrappedKey);

        key.Should().Equal(s_contentKey);
    }

    /// <summary>A wrap that does not open gives a new random key each time, and no error.</summary>
    [Theory(DisplayName = "EncryptedTokenReader: gives a random key for a wrap with")]
    [MemberData(nameof(BadWraps))]
    public void Should_GiveARandomKey_When_WrapDoesNotOpen(string name)
    {
        EncryptedTokenReader.UnwrapContentKey(s_wrappingKey, s_wrappedKey).Should().Equal(s_contentKey);

        byte[] first = EncryptedTokenReader.UnwrapContentKey(s_wrappingKey, s_badWraps[name]);
        byte[] second = EncryptedTokenReader.UnwrapContentKey(s_wrappingKey, s_badWraps[name]);

        first.Should().HaveCount(32).And.NotEqual(s_contentKey);
        second.Should().HaveCount(32).And.NotEqual(first);
    }

    /// <summary>A right token gives the text inside, with one key agreement.</summary>
    [Fact(DisplayName = "EncryptedTokenReader: opens a token of the house pair")]
    public void Should_GiveTheContent_When_TokenIsRight()
    {
        using var key = new CountingKey(TestEncryption.NewP384());
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        int before = key.Agreements;

        string? content = Open(reader, TestEncryption.Seal(key, "enc-1", Content));

        content.Should().Be(Content);
        (key.Agreements - before).Should().Be(1);
    }

    /// <summary>The <c>kid</c> alone chooses the key. A token for another one of the keys does not open.</summary>
    [Fact(DisplayName = "EncryptedTokenReader: opens a token with the key that its kid names and with no other")]
    public void Should_UseTheNamedKeyOnly_When_ThereAreTwoKeys()
    {
        using ECDiffieHellman first = TestEncryption.NewP384();
        using ECDiffieHellman second = TestEncryption.NewP384();
        using var firstKey = DecryptionKey.FromECDiffieHellman(first, "enc-1");
        using var secondKey = DecryptionKey.FromECDiffieHellman(second, "enc-2");
        var reader = new EncryptedTokenReader([firstKey, secondKey]);
        Open(reader, TestEncryption.Seal(first, "enc-1", Content)).Should().Be(Content);
        Open(reader, TestEncryption.Seal(second, "enc-2", Content)).Should().Be(Content);

        string? content = Open(reader, TestEncryption.Seal(second, "enc-1", Content));

        content.Should().BeNull();
    }

    /// <summary>A wrong header is refused before any key is used. The rest of the token is right.</summary>
    [Theory(DisplayName = "EncryptedTokenReader: needs no key to refuse a header with")]
    [MemberData(nameof(WrongHeaders))]
    public void Should_RefuseWithoutKeyAgreement_When_HeaderIsWrong(string name)
    {
        using var key = new CountingKey(TestEncryption.NewP384());
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        Open(reader, TestEncryption.Seal(key, "enc-1", Content)).Should().Be(Content, "the right header is the control");
        int before = key.Agreements;

        string? content = Open(reader, TestEncryption.Seal(key, "enc-1", Content, s_wrongHeaders[name]));

        content.Should().BeNull();
        (key.Agreements - before).Should().Be(0);
    }

    /// <summary>A part that is missing, damaged or too long gives the same failure, and never an exception.</summary>
    [Theory(DisplayName = "EncryptedTokenReader: refuses")]
    [MemberData(nameof(WrongParts))]
    public void Should_RefuseTheToken_When_OnePartIsWrong(string name)
    {
        (int part, Func<string, string> change) = s_wrongParts[name];
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        Open(reader, token).Should().Be(Content, "the token before the change is the control");
        string[] parts = token.Split('.');
        parts[part] = change(parts[part]);

        string? content = Open(reader, string.Join('.', parts));

        content.Should().BeNull();
    }

    /// <summary>Opens a token, and shows that the answer and the content agree. Null means that it did not open.</summary>
    private static string? Open(EncryptedTokenReader reader, string token)
    {
        TokenFormCheck.TryRead(token, out TokenForm? form, out _).Should().BeTrue("the token has the right form");

        bool isOpen = reader.TryOpen(form!, out string? content); // Not null when the form is right.

        isOpen.Should().Be(content is not null);
        return content;
    }
}
