using System;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// A private P-384 key that opens encrypted tokens. It counts for <c>ECDH-ES+A256KW</c> only. No member takes a password,
/// other text or raw bytes as a key.
/// </summary>
public sealed class DecryptionKey : TokenKey
{
    /// <summary>
    /// The key object. .NET does not promise that two threads can use one at once, so every use locks it. The lock is on
    /// the object itself, because the app can make more than one <see cref="DecryptionKey"/> from it.
    /// </summary>
    private readonly ECDiffieHellman _key;
    private readonly bool _isOwned;
    private readonly ECPoint _point;
    private bool _isReleased;

    /// <summary>Takes a key, and shows with one key agreement that its private part belongs to its public part.</summary>
    /// <param name="key">The key object.</param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint.</param>
    /// <param name="isOwned">Whether to dispose the object with this key. Otherwise it stays the app's own.</param>
    private DecryptionKey(ECDiffieHellman key, string? keyId, bool isOwned)
    {
        ThrowIfNotKeyId(keyId);
        _key = key;
        _isOwned = isOwned;
        _point = P384Point.Of(Use(own => own.ExportParameters(includePrivateParameters: false)));
        KeyId = keyId ?? P384Point.ThumbprintOf(_point);
        if (!HasItsPrivatePart())
        {
            throw new ArgumentException(
                $"The key '{KeyId}' cannot decrypt. It needs the private part that belongs to its public part.",
                nameof(key));
        }
    }

    /// <inheritdoc/>
    public override string Algorithm => HouseEncryption.Algorithm;

    /// <inheritdoc/>
    internal override string KeyId { get; }

    /// <summary>Makes a new random key. Its key ID is its RFC 7638 thumbprint.</summary>
    /// <returns>The new key. Dispose it when it is no longer needed.</returns>
    public static DecryptionKey Generate() =>
        new(ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384), keyId: null, isOwned: true);

    /// <summary>Uses an elliptic curve Diffie-Hellman key that the app already has.</summary>
    /// <param name="key">A P-384 key with its private part. Must not be null. It stays the app's to dispose.</param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint. An empty ID is refused.</param>
    /// <returns>The decryption key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is on another curve or has no private part, or the key ID is empty or not valid Unicode text. The message
    /// names the key or the value.
    /// </exception>
    public static DecryptionKey FromECDiffieHellman(ECDiffieHellman key, string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new DecryptionKey(key, keyId, isOwned: false);
    }

    /// <summary>Reads a private decryption key from a JSON Web Key.</summary>
    /// <param name="key">
    /// A P-384 key with its private part. Must not be null. Its <c>alg</c> is required and must be <c>ECDH-ES+A256KW</c>.
    /// When present, its <c>use</c> must be <c>enc</c>, and its <c>key_ops</c> must hold <c>deriveKey</c> or
    /// <c>deriveBits</c>. Without a <c>kid</c>, the key ID is the key's RFC 7638 thumbprint.
    /// </param>
    /// <returns>The decryption key. Dispose it when it is no longer needed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The key is of another kind or on another curve, has another <c>alg</c> or <c>use</c>, has no private part, or has a
    /// key ID that is empty or not valid Unicode text. The message names the key or the value.
    /// </exception>
    public static DecryptionKey FromJsonWebKey(JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (JwkParts.FindEncryptionProblem(key) is string problem)
        {
            throw NewKeyError(key, problem);
        }

        ECDiffieHellman? imported = null;
        try
        {
            imported = JwkParts.ImportECDiffieHellman(key);
            var result = new DecryptionKey(imported, key.Kid, isOwned: true);
            imported = null;
            return result;
        }
        catch (CryptographicException e)
        {
            throw NewKeyError(key, "its parts do not make a key with a private part", e);
        }
        finally
        {
            imported?.Dispose();
        }
    }

    /// <inheritdoc/>
    public override ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return ValueTask.FromResult(WritePublicJwk().ToJsonString());
    }

    /// <inheritdoc/>
    public override ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ECParameters parameters;
        try
        {
            parameters = Use(own => own.ExportParameters(includePrivateParameters: true));
        }
        catch (CryptographicException e)
        {
            throw new NotSupportedException($"The key '{KeyId}' does not give out its private part.", e);
        }

        JsonObject jwk = WritePublicJwk();
        jwk["d"] = JwkParts.Encode(parameters.D);
        CryptographicOperations.ZeroMemory(parameters.D);
        return ValueTask.FromResult(jwk.ToJsonString());
    }

    /// <summary>Agrees with the sender of a token on the key that wraps its content key. Threads can call it at once.</summary>
    /// <param name="sender">The sender's point, already checked.</param>
    /// <param name="partyUInfo">The decoded <c>apu</c>, or nothing when the header has none.</param>
    /// <param name="partyVInfo">The decoded <c>apv</c>, or nothing when the header has none.</param>
    /// <returns>A key of 32 bytes, which the caller clears after use, or null when this key cannot be used.</returns>
    internal byte[]? DeriveWrappingKey(ECPoint sender, byte[] partyUInfo, byte[] partyVInfo)
    {
        try
        {
            using ECDiffieHellman senderKey = P384Point.ToKey(sender);
            using ECDiffieHellmanPublicKey senderPublicKey = senderKey.PublicKey;
            return Use(own => Derive(own, senderPublicKey, partyUInfo, partyVInfo));
        }
        catch (Exception)
        {
            // The key object can be of any class, and the app may have disposed it. Then no token opens, and none throws.
            return null;
        }
    }

    /// <inheritdoc/>
    private protected override void ReleaseKey()
    {
        lock (_key)
        {
            _isReleased = true;
            if (_isOwned)
            {
                _key.Dispose();
            }
        }
    }

    private static byte[] Derive(
        ECDiffieHellman ownKey,
        ECDiffieHellmanPublicKey otherKey,
        byte[] partyUInfo,
        byte[] partyVInfo) =>
        ConcatKdf.DeriveKey(ownKey, otherKey, HouseEncryption.Algorithm, partyUInfo, partyVInfo, HouseEncryption.KeyLength);

    private static ArgumentException NewKeyError(JsonWebKey key, string problem, Exception? cause = null) =>
        new($"The key '{key.Kid}' with alg '{key.Alg}' cannot decrypt: {problem}.", nameof(key), cause);

    private TResult Use<TResult>(Func<ECDiffieHellman, TResult> use)
    {
        lock (_key)
        {
            ObjectDisposedException.ThrowIf(_isReleased, this);
            return use(_key);
        }
    }

    /// <summary>Whether the private part agrees with another key on the same secret as the public part does.</summary>
    private bool HasItsPrivatePart()
    {
        using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using ECDiffieHellmanPublicKey otherPublicKey = other.PublicKey;
        using ECDiffieHellman publicPart = P384Point.ToKey(_point);
        using ECDiffieHellmanPublicKey ownPublicKey = publicPart.PublicKey;
        byte[] expected = Derive(other, ownPublicKey, [], []);
        byte[] derived = [];
        try
        {
            derived = Use(own => Derive(own, otherPublicKey, [], []));
            return CryptographicOperations.FixedTimeEquals(derived, expected);
        }
        catch (Exception e) when (e is CryptographicException or InvalidOperationException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private JsonObject WritePublicJwk()
    {
        JsonObject jwk = P384Point.Write(_point);
        jwk["kid"] = KeyId;
        jwk["alg"] = Algorithm;
        jwk["use"] = JsonWebKeyUseNames.Enc;
        return jwk;
    }
}
