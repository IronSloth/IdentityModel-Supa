using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Makes encryption keys and encrypted tokens of the house pair for tests, without the library.</summary>
internal static class TestEncryption
{
    /// <summary>The house key wrap, which is the <c>alg</c> of every key and token here.</summary>
    internal const string Algorithm = "ECDH-ES+A256KW";

    private const int Block = 8;
    private const int TagLength = 16;
    private const ulong InitialValue = 0xA6A6A6A6A6A6A6A6;

    /// <summary>Makes a new key pair on P-384.</summary>
    internal static ECDiffieHellman NewP384() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

    /// <summary>Writes the public part of a key. Without an ID or an algorithm, that member is left out.</summary>
    internal static JsonObject Public(ECDiffieHellman key, string? keyId, string? algorithm = Algorithm)
    {
        JsonObject jwk = WriteEpk(key).With("use", "enc");
        if (keyId is not null)
        {
            jwk["kid"] = keyId;
        }

        if (algorithm is not null)
        {
            jwk["alg"] = algorithm;
        }

        return jwk;
    }

    /// <summary>Writes a key with its private part.</summary>
    internal static JsonObject Private(ECDiffieHellman key, string? keyId, string? algorithm = Algorithm) =>
        Public(key, keyId, algorithm).With("d", TestKeys.Encode(key.ExportParameters(includePrivateParameters: true).D));

    /// <summary>Writes the public part of a key as an <c>epk</c>.</summary>
    internal static JsonObject WriteEpk(ECDiffieHellman key)
    {
        ECPoint point = key.ExportParameters(includePrivateParameters: false).Q;
        return new JsonObject
        {
            ["kty"] = "EC",
            ["crv"] = $"P-{key.KeySize}",
            ["x"] = TestKeys.Encode(point.X),
            ["y"] = TestKeys.Encode(point.Y),
        };
    }

    /// <summary>The key ID that RFC 7638 gives a P-384 key.</summary>
    internal static string ThumbprintOf(ECDiffieHellman key)
    {
        ECPoint point = key.ExportParameters(includePrivateParameters: false).Q;
        string json = $$"""{"crv":"P-384","kty":"EC","x":"{{TestKeys.Encode(point.X)}}","y":"{{TestKeys.Encode(point.Y)}}"}""";
        return TestKeys.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }

    /// <summary>
    /// Encrypts a text for a key. The header is changed before the content is encrypted, so nothing but the change can be
    /// wrong with the token.
    /// </summary>
    internal static string Seal(ECDiffieHellman recipient, string keyId, string content, Action<JsonObject>? changeHeader = null)
    {
        using ECDiffieHellman sender = NewP384();
        using ECDiffieHellmanPublicKey recipientKey = recipient.PublicKey;
        byte[] wrappingKey = sender.DeriveKeyFromHash(
            recipientKey,
            HashAlgorithmName.SHA256,
            [0, 0, 0, 1],
            [0, 0, 0, 14, .. "ECDH-ES+A256KW"u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        byte[] contentKey = RandomNumberGenerator.GetBytes(32);
        var header = new JsonObject
        {
            ["alg"] = Algorithm,
            ["enc"] = "A256GCM",
            ["kid"] = keyId,
            ["cty"] = "JWT",
            ["epk"] = WriteEpk(sender),
        };
        changeHeader?.Invoke(header);
        string encodedHeader = TestToken.Encode(header.ToJsonString());
        byte[] iv = RandomNumberGenerator.GetBytes(12);
        byte[] plain = Encoding.UTF8.GetBytes(content);
        byte[] encrypted = new byte[plain.Length];
        byte[] tag = new byte[TagLength];
        using var gcm = new AesGcm(contentKey, TagLength);
        gcm.Encrypt(iv, plain, encrypted, tag, Encoding.ASCII.GetBytes(encodedHeader));

        return string.Join(
            '.',
            encodedHeader,
            TestKeys.Encode(Wrap(wrappingKey, contentKey)),
            TestKeys.Encode(iv),
            TestKeys.Encode(encrypted),
            TestKeys.Encode(tag));
    }

    /// <summary>The AES key wrap of RFC 3394.</summary>
    internal static byte[] Wrap(byte[] wrappingKey, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Key = wrappingKey;
        byte[] result = [.. new byte[Block], .. key];
        int count = key.Length / Block;
        ulong check = InitialValue;
        for (int step = 1; step <= 6 * count; step++)
        {
            Span<byte> part = result.AsSpan((((step - 1) % count) + 1) * Block, Block);
            byte[] input = [.. new byte[Block], .. part];
            BinaryPrimitives.WriteUInt64BigEndian(input, check);
            byte[] output = aes.EncryptEcb(input, PaddingMode.None);
            check = BinaryPrimitives.ReadUInt64BigEndian(output) ^ (ulong)step;
            output.AsSpan(Block).CopyTo(part);
        }

        BinaryPrimitives.WriteUInt64BigEndian(result, check);

        return result;
    }
}
