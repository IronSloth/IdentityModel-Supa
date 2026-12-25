using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The public P-384 key of the API that an encrypted token is for. Only the holder of its private part can open the token.
/// It holds no private part, so there is nothing to dispose.
/// </summary>
public sealed class EncryptionKey
{
    /// <summary>The text is encoded again and never shown in a web page, so only what JSON itself needs is escaped.</summary>
    private static readonly JsonSerializerOptions s_headerOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The key itself. Threads can share it, which they cannot do with a key object of .NET.</summary>
    private readonly ECPoint _point;
    private readonly string _keyId;

    private EncryptionKey(ECPoint point, string? keyId)
    {
        TokenKey.ThrowIfNotKeyId(keyId);
        _point = point;
        _keyId = keyId ?? P384Point.ThumbprintOf(point);
    }

    /// <summary>Uses a public elliptic curve Diffie-Hellman key that the app already has.</summary>
    /// <param name="key">A P-384 key. Must not be null. It is copied, and stays the app's to dispose.</param>
    /// <param name="keyId">
    /// The key ID, exactly as the API knows it. Null means the key's RFC 7638 thumbprint. An empty ID is refused.
    /// </param>
    /// <returns>The encryption key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is on another curve, or the key ID is empty or not valid Unicode text. The message names the curve or the
    /// value.
    /// </exception>
    public static EncryptionKey FromECDiffieHellman(ECDiffieHellmanPublicKey key, string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new EncryptionKey(P384Point.Of(key.ExportParameters()), keyId);
    }

    /// <summary>Reads a public encryption key from a JSON Web Key.</summary>
    /// <param name="key">
    /// A P-384 key without a private part. Must not be null. Its <c>alg</c> is required and must be <c>ECDH-ES+A256KW</c>.
    /// When present, its <c>use</c> must be <c>enc</c>, and its <c>key_ops</c> must hold <c>deriveKey</c> or
    /// <c>deriveBits</c>. Without a <c>kid</c>, the key ID is the key's RFC 7638 thumbprint.
    /// </param>
    /// <returns>The encryption key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is of another kind or on another curve, has another <c>alg</c> or <c>use</c>, holds a private part, or has a
    /// key ID that is empty or not valid Unicode text. The message names the key ID and the <c>alg</c>.
    /// </exception>
    public static EncryptionKey FromJsonWebKey(JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        string? problem = JwkParts.HasPrivatePart(key) ? "it holds a private part" : JwkParts.FindEncryptionProblem(key);
        if (problem is not null)
        {
            throw NewKeyError(key, problem);
        }

        try
        {
            return new EncryptionKey(JwkParts.ReadP384Point(key), key.Kid);
        }
        catch (CryptographicException e)
        {
            throw NewKeyError(key, "its parts do not make a key", e);
        }
    }

    /// <summary>Encrypts a signed token for this key. Every call uses a new sender key, content key and IV.</summary>
    /// <param name="signedToken">The signed token in its compact form.</param>
    /// <returns>The encrypted token in its compact form.</returns>
    internal string Encrypt(string signedToken)
    {
        using var sender = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using ECDiffieHellman recipient = P384Point.ToKey(_point);
        using ECDiffieHellmanPublicKey recipientKey = recipient.PublicKey;
        var header = new JsonObject
        {
            ["alg"] = HouseEncryption.Algorithm,
            ["enc"] = HouseEncryption.ContentAlgorithm,
            ["kid"] = _keyId,
            ["cty"] = HouseEncryption.ContentType,
            ["epk"] = P384Point.Write(sender.ExportParameters(includePrivateParameters: false).Q),
        };
        string encodedHeader = JwkParts.Encode(Encoding.UTF8.GetBytes(header.ToJsonString(s_headerOptions)));

        byte[] wrappingKey = [];
        byte[] contentKey = RandomNumberGenerator.GetBytes(HouseEncryption.KeyLength);
        byte[] content = Encoding.ASCII.GetBytes(signedToken);
        try
        {
            wrappingKey = ConcatKdf.DeriveKey(
                sender,
                recipientKey,
                HouseEncryption.Algorithm,
                partyUInfo: [],
                partyVInfo: [],
                HouseEncryption.KeyLength);
            using var aes = Aes.Create();
            aes.SetKey(wrappingKey);
            byte[] wrappedKey = aes.EncryptKeyWrap(contentKey);

            byte[] iv = RandomNumberGenerator.GetBytes(HouseEncryption.IvLength);
            byte[] encrypted = new byte[content.Length];
            byte[] tag = new byte[HouseEncryption.TagLength];
            using var gcm = new AesGcm(contentKey, HouseEncryption.TagLength);
            gcm.Encrypt(iv, content, encrypted, tag, Encoding.ASCII.GetBytes(encodedHeader));

            return string.Join(
                '.',
                encodedHeader,
                JwkParts.Encode(wrappedKey),
                JwkParts.Encode(iv),
                JwkParts.Encode(encrypted),
                JwkParts.Encode(tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            CryptographicOperations.ZeroMemory(contentKey);
            CryptographicOperations.ZeroMemory(content);
        }
    }

    private static ArgumentException NewKeyError(JsonWebKey key, string problem, Exception? cause = null) =>
        new($"The key '{key.Kid}' with alg '{key.Alg}' cannot encrypt: {problem}.", nameof(key), cause);
}
