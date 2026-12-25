using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>What is inside an encrypted token.</summary>
/// <param name="ContentKey">The content key.</param>
/// <param name="Content">The decrypted text.</param>
internal sealed record OpenedToken(byte[] ContentKey, string Content);

/// <summary>
/// Makes encrypted tokens for one P-384 key without the library, with every key wrap and content encryption that the tests
/// need. It also opens tokens of the house pair.
/// </summary>
/// <param name="recipient">The key of the API. Only its public part is used here.</param>
/// <param name="keyId">The <c>kid</c> of that key.</param>
internal sealed class TestEnvelope(ECDiffieHellman recipient, string keyId)
{
    /// <summary>The house key wrap.</summary>
    public const string HouseAlgorithm = "ECDH-ES+A256KW";

    /// <summary>The house content encryption.</summary>
    public const string HouseEncryption = "A256GCM";

    private const int TagLength = 16;

    /// <summary>The key wrap. The token is really made with it.</summary>
    public string Algorithm { get; init; } = HouseAlgorithm;

    /// <summary>The content encryption. The token is really made with it.</summary>
    public string Encryption { get; init; } = HouseEncryption;

    /// <summary>The sender's key pair, or null for a new one.</summary>
    public ECParameters? Sender { get; init; }

    /// <summary>What goes into the key derivation as <c>apu</c>. The header gets it too, unless it is empty.</summary>
    public byte[] PartyUInfo { get; init; } = [];

    /// <summary>What goes into the key derivation as <c>apv</c>. The header gets it too, unless it is empty.</summary>
    public byte[] PartyVInfo { get; init; } = [];

    /// <summary>
    /// Changes the finished header before the content is encrypted, so nothing but the change can be wrong with the token.
    /// </summary>
    public Action<JsonObject> ChangeHeader { get; init; } = _ => { };

    /// <summary>Writes the header's text, for a header that a <see cref="JsonObject"/> cannot hold.</summary>
    public Func<JsonObject, string> WriteHeader { get; init; } = header => header.ToJsonString();

    /// <summary>Opens a token of the house pair that has no <c>apu</c> and no <c>apv</c>.</summary>
    /// <param name="token">The token.</param>
    /// <param name="key">The private key of its receiver.</param>
    /// <exception cref="CryptographicException">The token does not open.</exception>
    public static OpenedToken Open(string token, ECDiffieHellman key)
    {
        JsonElement epk = TestToken.ReadHeader(token).GetProperty("epk");
        using var sender = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP384,
            Q =
            {
                X = Base64Url.DecodeFromChars(epk.GetProperty("x").GetString()),
                Y = Base64Url.DecodeFromChars(epk.GetProperty("y").GetString()),
            },
        });
        byte[] wrappingKey = Derive(key, sender, HouseAlgorithm, 32, [], []);
        byte[] contentKey = TestKeyWrap.Unwrap(wrappingKey, TestToken.ReadPart(token, 1));
        byte[] encrypted = TestToken.ReadPart(token, 3);
        byte[] content = new byte[encrypted.Length];
        using var gcm = new AesGcm(contentKey, TagLength);
        gcm.Decrypt(
            TestToken.ReadPart(token, 2),
            encrypted,
            TestToken.ReadPart(token, 4),
            content,
            Encoding.ASCII.GetBytes(token.Split('.')[0]));

        return new OpenedToken(contentKey, Encoding.UTF8.GetString(content));
    }

    /// <summary>Writes a point as an <c>epk</c>.</summary>
    /// <param name="point">The point.</param>
    /// <param name="curve">The value of <c>crv</c>.</param>
    public static JsonObject WriteEpk(ECPoint point, string curve) =>
        new() { ["kty"] = "EC", ["crv"] = curve, ["x"] = Encode(point.X), ["y"] = Encode(point.Y) };

    /// <summary>Encodes bytes as base64url. Null gives empty text.</summary>
    public static string Encode(byte[]? data) => Base64Url.EncodeToString(data);

    /// <summary>Encrypts a text.</summary>
    public string Seal(string content) => Seal(Encoding.UTF8.GetBytes(content));

    /// <summary>Encrypts any bytes.</summary>
    public string Seal(byte[] content)
    {
        var header = new JsonObject
        {
            ["alg"] = Algorithm,
            ["enc"] = Encryption,
            ["kid"] = keyId,
            ["cty"] = "JWT",
        };
        (byte[] contentKey, byte[] wrappedKey) = MakeContentKey(header);
        ChangeHeader(header);
        string encodedHeader = Encode(Encoding.UTF8.GetBytes(WriteHeader(header)));
        byte[] headerBytes = Encoding.ASCII.GetBytes(encodedHeader);
        (byte[] iv, byte[] encrypted, byte[] tag) = Encryption.Contains("CBC", StringComparison.Ordinal)
            ? EncryptWithCbc(contentKey, content, headerBytes)
            : EncryptWithGcm(contentKey, content, headerBytes);

        return string.Join('.', encodedHeader, Encode(wrappedKey), Encode(iv), Encode(encrypted), Encode(tag));
    }

    /// <summary>The Concat KDF of RFC 7518 section 4.6.2, in one round.</summary>
    private static byte[] Derive(
        ECDiffieHellman ownKey,
        ECDiffieHellman otherKey,
        string name,
        int length,
        byte[] partyUInfo,
        byte[] partyVInfo)
    {
        byte[] otherInfo =
        [
            .. WithLength(Encoding.ASCII.GetBytes(name)),
            .. WithLength(partyUInfo),
            .. WithLength(partyVInfo),
            .. ToBytes(length * 8),
        ];
        using ECDiffieHellmanPublicKey publicKey = otherKey.PublicKey;

        return ownKey.DeriveKeyFromHash(publicKey, HashAlgorithmName.SHA256, ToBytes(1), otherInfo)[..length];
    }

    private static byte[] WithLength(byte[] data) => [.. ToBytes(data.Length), .. data];

    private static byte[] ToBytes(int value)
    {
        byte[] bytes = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);

        return bytes;
    }

    private static byte[] WrapWithRsa(byte[] contentKey, RSAEncryptionPadding padding)
    {
        using var key = RSA.Create(3072);

        return key.Encrypt(contentKey, padding);
    }

    /// <summary>RFC 7518 section 4.7. The header gets the IV and the tag of the wrap.</summary>
    private static byte[] WrapWithGcm(JsonObject header, byte[] contentKey)
    {
        (byte[] iv, byte[] wrappedKey, byte[] tag) = EncryptWithGcm(RandomNumberGenerator.GetBytes(32), contentKey, []);
        header["iv"] = Encode(iv);
        header["tag"] = Encode(tag);

        return wrappedKey;
    }

    private static (byte[] Iv, byte[] Encrypted, byte[] Tag) EncryptWithGcm(byte[] key, byte[] content, byte[] header)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(12);
        byte[] encrypted = new byte[content.Length];
        byte[] tag = new byte[TagLength];
        using var gcm = new AesGcm(key, TagLength);
        gcm.Encrypt(iv, content, encrypted, tag, header);

        return (iv, encrypted, tag);
    }

    /// <summary>RFC 7518 section 5.2. The first half of the key makes the MAC, and half of the MAC is the tag.</summary>
    private static (byte[] Iv, byte[] Encrypted, byte[] Tag) EncryptWithCbc(byte[] key, byte[] content, byte[] header)
    {
        int half = key.Length / 2;
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        using var aes = Aes.Create();
        aes.Key = key[half..];
        byte[] encrypted = aes.EncryptCbc(content, iv);
        byte[] data = [.. header, .. iv, .. encrypted, .. ToBytes(0), .. ToBytes(header.Length * 8)];
        byte[] mac = half == 16 ? HMACSHA256.HashData(key[..half], data) : HMACSHA512.HashData(key[..half], data);

        return (iv, encrypted, mac[..half]);
    }

    /// <summary>Makes the content key and wraps it. The header gets the fields that the key wrap needs.</summary>
    private (byte[] ContentKey, byte[] WrappedKey) MakeContentKey(JsonObject header)
    {
        int length = Encryption switch
        {
            "A128GCM" => 16,
            "A192GCM" => 24,
            "A256GCM" or "A128CBC-HS256" => 32,
            "A256CBC-HS512" => 64,
            _ => throw new InvalidOperationException($"No test encrypts with {Encryption}."),
        };
        if (Algorithm == "ECDH-ES")
        {
            return (Agree(header, Encryption, length), []);
        }

        byte[] contentKey = RandomNumberGenerator.GetBytes(length);

        // No member of the library takes an RSA or symmetric key, so the receiver's key of those rows stays in here.
        return (contentKey, Algorithm switch
        {
            "ECDH-ES+A128KW" => TestKeyWrap.Wrap(Agree(header, Algorithm, 16), contentKey),
            "ECDH-ES+A192KW" => TestKeyWrap.Wrap(Agree(header, Algorithm, 24), contentKey),
            HouseAlgorithm => TestKeyWrap.Wrap(Agree(header, Algorithm, 32), contentKey),
            "RSA1_5" => WrapWithRsa(contentKey, RSAEncryptionPadding.Pkcs1),
            "RSA-OAEP" => WrapWithRsa(contentKey, RSAEncryptionPadding.OaepSHA1),
            "RSA-OAEP-256" => WrapWithRsa(contentKey, RSAEncryptionPadding.OaepSHA256),
            "dir" => [],
            "A256KW" => TestKeyWrap.Wrap(RandomNumberGenerator.GetBytes(32), contentKey),
            "A256GCMKW" => WrapWithGcm(header, contentKey),
            _ => throw new InvalidOperationException($"No test wraps a key with {Algorithm}."),
        });
    }

    /// <summary>Agrees on a key with the recipient, and writes <c>epk</c>, <c>apu</c> and <c>apv</c>.</summary>
    private byte[] Agree(JsonObject header, string name, int length)
    {
        using ECDiffieHellman sender = Sender is ECParameters parameters
            ? ECDiffieHellman.Create(parameters)
            : ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        header["epk"] = WriteEpk(sender.ExportParameters(includePrivateParameters: false).Q, "P-384");
        if (PartyUInfo.Length > 0)
        {
            header["apu"] = Encode(PartyUInfo);
        }

        if (PartyVInfo.Length > 0)
        {
            header["apv"] = Encode(PartyVInfo);
        }

        return Derive(sender, recipient, name, length, PartyUInfo, PartyVInfo);
    }
}
