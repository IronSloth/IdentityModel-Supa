using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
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
    public static SigningKey Generate(string algorithm = SigningAlgorithms.ES384)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (EcAlgorithm.WithName(algorithm) is EcAlgorithm ec)
        {
            return Own(ECDsa.Create(ec.Curve), algorithm, keyId: null);
        }

        MLDsaAlgorithm mlDsa = MLDsaAlgorithms.WithName(algorithm)
            ?? throw new ArgumentException($"'{algorithm}' is not a house algorithm.", nameof(algorithm));
        MLDsaAlgorithms.ThrowIfNotSupported(algorithm, MLDsa.IsSupported);
        return Own(MLDsa.GenerateKey(mlDsa), algorithm, keyId: null);
    }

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
    /// ID is empty or not valid Unicode text. The message names the value.
    /// </exception>
    public static SigningKey FromECDsa(ECDsa key, string algorithm = SigningAlgorithms.ES384, string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(algorithm);
        EcAlgorithm ec = EcAlgorithm.WithName(algorithm)
            ?? throw new ArgumentException($"'{algorithm}' is not a house algorithm for an ECDSA key.", nameof(algorithm));

        if (!ec.IsOn(key.ExportParameters(includePrivateParameters: false).Curve))
        {
            throw new ArgumentException($"{algorithm} needs a key on {ec.CurveName}.", nameof(key));
        }

        return new LocalSigningKey(new ECDsaSecurityKey(key), algorithm, keyId, ownedKey: null);
    }

    /// <summary>Uses an ML-DSA key that the app already has. The key itself decides the algorithm.</summary>
    /// <param name="key">
    /// An ML-DSA-65 or ML-DSA-87 key with its private part. Must not be null. It stays the app's to dispose.
    /// </param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint. An empty ID is refused.</param>
    /// <returns>The signing key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key has another parameter set, which the message names, or it has no private part, or the key ID is empty or not
    /// valid Unicode text.
    /// </exception>
    public static SigningKey FromMLDsa(MLDsa key, string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        string algorithm = MLDsaAlgorithms.WithName(key.Algorithm.Name)?.Name
            ?? throw new ArgumentException($"'{key.Algorithm.Name}' is not a house algorithm.", nameof(key));

        return new LocalSigningKey(new MlDsaSecurityKey(key), algorithm, keyId, ownedKey: null);
    }

    /// <summary>Reads a private signing key from a JSON Web Key.</summary>
    /// <param name="key">
    /// A P-384, P-521, ML-DSA-65 or ML-DSA-87 key with its private part. Must not be null. Its <c>alg</c> is required and
    /// must match its kind. When present, its <c>use</c> must be <c>sig</c>, and its <c>key_ops</c> must hold
    /// <c>sign</c>. Without a <c>kid</c>, the key ID is the key's RFC 7638 thumbprint.
    /// </param>
    /// <returns>The signing key. Dispose it when it is no longer needed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is of another kind, such as a symmetric or RSA key, has another <c>alg</c> or <c>use</c>, has no private
    /// part, or has a key ID that is empty or not valid Unicode text. The message names the key or the value.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// <paramref name="key"/> needs ML-DSA, and the platform does not support it.
    /// </exception>
    public static SigningKey FromJsonWebKey(JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        string? algorithm = JwkParts.HouseAlgorithmOf(key);
        if (algorithm is null || key.Alg != algorithm)
        {
            throw NewKeyError(key, "its kind and its alg do not fit one house algorithm");
        }

        if (!JwkParts.IsFor(key, "sign"))
        {
            throw NewKeyError(key, $"its use '{key.Use}' or its key_ops do not allow signing");
        }

        try
        {
            if (MLDsaAlgorithms.WithName(algorithm) is MLDsaAlgorithm mlDsa)
            {
                MLDsaAlgorithms.ThrowIfNotSupported(algorithm, MLDsa.IsSupported);
                return Own(JwkParts.ImportPrivateMLDsa(key, mlDsa), algorithm, key.Kid);
            }

            return Own(JwkParts.ImportEC(key, withPrivatePart: true), algorithm, key.Kid);
        }
        catch (CryptographicException e)
        {
            throw NewKeyError(key, "its parts do not make a key with a private part", e);
        }
    }

    /// <summary>Signs data with the key's one algorithm.</summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="ct">Cancels the work.</param>
    /// <returns>The signature, as a signed token holds it.</returns>
    internal async ValueTask<byte[]> SignAsync(byte[] data, CancellationToken ct) =>
        (await SignAsync((_, _) => data, ct).ConfigureAwait(false)).Signature;

    /// <summary>
    /// Signs data that names the key, as the header of a token does. A key in OpenBao can get a new version at any time, so
    /// the key says here which version signs.
    /// </summary>
    /// <param name="writeData">
    /// Writes the data for the algorithm and the key ID that it gets, in this order. It is called again when another
    /// version has to sign.
    /// </param>
    /// <param name="ct">Cancels the work.</param>
    /// <returns>The data as it was signed, and its signature as a signed token holds it.</returns>
    internal abstract ValueTask<(byte[] Data, byte[] Signature)> SignAsync(
        Func<string, string, byte[]> writeData,
        CancellationToken ct);

    private static LocalSigningKey Own(ECDsa key, string algorithm, string? keyId) =>
        new(new ECDsaSecurityKey(key), algorithm, keyId, ownedKey: key);

    private static LocalSigningKey Own(MLDsa key, string algorithm, string? keyId) =>
        new(new MlDsaSecurityKey(key), algorithm, keyId, ownedKey: key);

    private static ArgumentException NewKeyError(JsonWebKey key, string problem, Exception? cause = null) =>
        new($"The key '{key.Kid}' with alg '{key.Alg}' cannot sign: {problem}.", nameof(key), cause);
}
