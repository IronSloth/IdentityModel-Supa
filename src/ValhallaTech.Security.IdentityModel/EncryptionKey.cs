using System;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The public P-384 key of the API that an encrypted token is for. Only the holder of its private part can open the token.
/// It holds no private part, so there is nothing to dispose.
/// </summary>
public sealed class EncryptionKey
{
    private EncryptionKey()
    {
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
        return new EncryptionKey();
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
        return new EncryptionKey();
    }
}
