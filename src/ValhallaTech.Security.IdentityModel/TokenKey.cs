using System;
using System.Collections.Generic;
using System.Text.Unicode;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// A key pair that belongs to the app. It counts for exactly one algorithm. Only this library can derive from it.
/// </summary>
public abstract class TokenKey : IDisposable
{
    /// <summary>Limits derived classes to this library.</summary>
    internal TokenKey()
    {
    }

    /// <summary>The one algorithm that this key counts for, such as <c>ES384</c>. Never null.</summary>
    /// <exception cref="InvalidOperationException">
    /// The key is an <see cref="OpenBaoSigningKey"/> that has not been read from OpenBao yet.
    /// </exception>
    public abstract string Algorithm { get; }

    /// <summary>The key ID, written as <c>kid</c>. Never empty.</summary>
    internal abstract string KeyId { get; }

    /// <summary>
    /// Writes the public parts of keys as a JSON Web Key Set, ready to publish. The set never holds private material.
    /// </summary>
    /// <param name="keys">
    /// The keys to write. Neither the sequence nor a key in it may be null, and no two keys may have the same key ID.
    /// </param>
    /// <param name="ct">Cancels the export.</param>
    /// <returns>
    /// The JSON text of the key set. Never null. It has one entry for each key. For a key in OpenBao, it has one for each
    /// version from the key's <c>min_decryption_version</c> on.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="keys"/> is null.</exception>
    /// <exception cref="ArgumentException">A key is null, or two keys have the same key ID. The message names the ID.</exception>
    /// <exception cref="InvalidOperationException">
    /// OpenBao did not give a key that the library can use. The message names OpenBao and the key.
    /// </exception>
    public static async ValueTask<string> ExportPublicKeySetAsync(IEnumerable<TokenKey> keys, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var jwks = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (TokenKey key in keys)
        {
            if (key is null)
            {
                throw new ArgumentException("A key is null.", nameof(keys));
            }

            foreach ((string keyId, string jwk) in await key.ExportPublishedJwksAsync(ct).ConfigureAwait(false))
            {
                if (!jwks.TryAdd(keyId, jwk))
                {
                    throw new ArgumentException($"Two keys have the key ID '{keyId}'.", nameof(keys));
                }
            }
        }

        return $$"""{"keys":[{{string.Join(',', jwks.Values)}}]}""";
    }

    /// <summary>
    /// Writes the public key as a JSON Web Key, with its key ID (<c>kid</c>) and its algorithm (<c>alg</c>). The result
    /// never holds private material.
    /// </summary>
    /// <param name="ct">Cancels the export.</param>
    /// <returns>The JSON text of the key. Never null.</returns>
    public abstract ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default);

    /// <summary>
    /// Writes the whole key as a JSON Web Key, <b>private part included</b>. Anyone who holds the result can use the key,
    /// so never publish, send or log it. To publish a key, use <see cref="ExportPublicJwkAsync"/>.
    /// </summary>
    /// <param name="ct">Cancels the export.</param>
    /// <returns>The JSON text of the key with its private part. Never null.</returns>
    /// <exception cref="NotSupportedException">The key does not give out its private part.</exception>
    public abstract ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default);

    /// <summary>
    /// Releases the key. A key object that the app passed in is not disposed, because it stays the app's own.
    /// </summary>
    public void Dispose()
    {
        ReleaseKey();
        GC.SuppressFinalize(this);
    }

    /// <summary>Refuses a key ID that is empty or not valid Unicode text. Null stands for no ID, and is allowed.</summary>
    /// <exception cref="ArgumentException">The key ID is refused.</exception>
    internal static void ThrowIfNotKeyId(string? keyId)
    {
        if (keyId is "")
        {
            throw new ArgumentException("The key ID must not be empty.", nameof(keyId));
        }

        if (!Utf16.IsValid(keyId))
        {
            throw new ArgumentException("The key ID must be valid Unicode text.", nameof(keyId));
        }
    }

    /// <summary>Writes every entry that a published key set holds for this key, each with its key ID.</summary>
    /// <param name="ct">Cancels the export.</param>
    internal virtual async ValueTask<IReadOnlyList<(string KeyId, string Jwk)>> ExportPublishedJwksAsync(
        CancellationToken ct) => [(KeyId, await ExportPublicJwkAsync(ct).ConfigureAwait(false))];

    /// <summary>Releases what this key created itself.</summary>
    private protected abstract void ReleaseKey();
}
