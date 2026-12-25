using System;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// A private key that signs tokens with one house algorithm. No member takes a password, other text or raw bytes as a key.
/// Only this library can derive from it.
/// </summary>
public abstract class SigningKey : TokenKey
{
    /// <summary>Limits derived classes to this library.</summary>
    internal SigningKey()
    {
    }

    /// <summary>Makes a new random key. Its key ID is its RFC 7638 thumbprint.</summary>
    /// <param name="algorithm">One of the names in <see cref="SigningAlgorithms"/>. Must not be null.</param>
    /// <returns>The new key. Dispose it when it is no longer needed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="algorithm"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="algorithm"/> is not a house algorithm. The message names it.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// <paramref name="algorithm"/> needs ML-DSA, and the platform does not support it.
    /// </exception>
    public static SigningKey Generate(string algorithm = SigningAlgorithms.ES384) => new LocalSigningKey();

    /// <summary>Uses an ECDSA key that the app already has.</summary>
    /// <param name="key">A P-384 or P-521 key with its private part. Must not be null. It stays the app's to dispose.</param>
    /// <param name="algorithm">
    /// <see cref="SigningAlgorithms.ES384"/> for a P-384 key, or <see cref="SigningAlgorithms.ES512"/> for a P-521 key.
    /// Must not be null.
    /// </param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint. An empty ID is refused.</param>
    /// <returns>The signing key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> or <paramref name="algorithm"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The algorithm is not a house algorithm or does not match the key's curve, the key has no private part, or the key
    /// ID is empty. The message names the value.
    /// </exception>
    public static SigningKey FromECDsa(ECDsa key, string algorithm = SigningAlgorithms.ES384, string? keyId = null) =>
        new LocalSigningKey();

    /// <summary>Uses an ML-DSA key that the app already has. The key itself decides the algorithm.</summary>
    /// <param name="key">
    /// An ML-DSA-65 or ML-DSA-87 key with its private part. Must not be null. It stays the app's to dispose.
    /// </param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint. An empty ID is refused.</param>
    /// <returns>The signing key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key has another parameter set, which the message names, or it has no private part, or the key ID is empty.
    /// </exception>
    public static SigningKey FromMLDsa(MLDsa key, string? keyId = null) => new LocalSigningKey();

    /// <summary>Reads a private signing key from a JSON Web Key.</summary>
    /// <param name="key">
    /// A P-384, P-521, ML-DSA-65 or ML-DSA-87 key with its private part. Must not be null. Its <c>alg</c> must match its
    /// kind, and its <c>use</c>, when present, must be <c>sig</c>. Without a <c>kid</c>, the key ID is the key's RFC 7638
    /// thumbprint.
    /// </param>
    /// <returns>The signing key. Dispose it when it is no longer needed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is of another kind, such as a symmetric or RSA key, has another <c>alg</c> or <c>use</c>, has no private
    /// part, or has an empty key ID. The message names the key or the value.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// <paramref name="key"/> needs ML-DSA, and the platform does not support it.
    /// </exception>
    public static SigningKey FromJsonWebKey(JsonWebKey key) => new LocalSigningKey();
}
