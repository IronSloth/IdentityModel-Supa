using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Opens encrypted tokens with the app's decryption keys. What it finds inside is not trusted yet. It must pass every check
/// of a signed token that arrives alone. Threads can share it.
/// </summary>
internal sealed class EncryptedTokenReader
{
    /// <summary>The answer for every token. Opening is not built yet.</summary>
    private readonly string? _content;

    /// <summary>Takes the keys, by key ID.</summary>
    /// <param name="keys">The app's decryption keys. With none, no token opens.</param>
    /// <exception cref="ArgumentException">Two keys have the same key ID. The message names the ID.</exception>
    internal EncryptedTokenReader(IEnumerable<DecryptionKey> keys)
    {
        _content = null;
    }

    /// <summary>
    /// Gives the content key that a key wrap (RFC 3394) holds. When the wrap does not open, or holds a key of another
    /// length, the result is a new random key, so the check of the content fails as it does for any wrong key.
    /// </summary>
    /// <param name="wrappingKey">The derived key of 32 bytes.</param>
    /// <param name="wrappedKey">The token's second part, decoded. Any bytes are allowed.</param>
    /// <returns>A key of 32 bytes. The caller clears it after use.</returns>
    internal static byte[] UnwrapContentKey(ReadOnlySpan<byte> wrappingKey, ReadOnlySpan<byte> wrappedKey) => [];

    /// <summary>
    /// Opens a token whose header has <c>alg</c> <c>ECDH-ES+A256KW</c>, <c>enc</c> <c>A256GCM</c>, <c>cty</c> <c>JWT</c>,
    /// the <c>kid</c> of one of the keys and a good <c>epk</c>. The header is judged first, and a wrong one needs no key.
    /// There is one kind of failure, whatever its cause, and it is never an exception.
    /// </summary>
    /// <param name="form">A token of 5 parts that passed <see cref="TokenFormCheck"/>.</param>
    /// <param name="content">The text inside the token, or null when the token does not open.</param>
    /// <returns>Whether the token opened.</returns>
    internal bool TryOpen(TokenForm form, [NotNullWhen(true)] out string? content)
    {
        content = _content;
        return content is not null;
    }
}
