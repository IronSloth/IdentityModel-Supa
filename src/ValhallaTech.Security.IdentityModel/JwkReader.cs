using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Reads the public keys of one issuer from JSON Web Keys, and decides which of them count. A key counts when its kind,
/// <c>alg</c>, <c>use</c>, <c>key_ops</c> and size fit one of the algorithms that the issuer may use.
/// </summary>
internal static class JwkReader
{
    /// <summary>
    /// Reads a key set that an issuer published. A key that does not count, holds a private part or has no usable ID is
    /// left out. When a key ID repeats among all entries of the set, every key with that ID is left out. The other keys
    /// still count.
    /// </summary>
    /// <param name="keySet">The JSON text that the issuer sent. Any text is allowed.</param>
    /// <param name="algorithms">
    /// The algorithms that the issuer may use, with the app's choices and the platform's support already applied.
    /// </param>
    /// <param name="keys">
    /// The keys that count, by key ID, letter case included. Empty when the text is not a key set.
    /// </param>
    /// <returns>Whether the text is a key set. A set in which no key counts is one too.</returns>
    internal static bool TryReadPublished(
        string keySet,
        IReadOnlySet<string> algorithms,
        out IReadOnlyDictionary<string, IssuerKey> keys)
    {
        keys = ReadOnlyDictionary<string, IssuerKey>.Empty;
        return false;
    }

    /// <summary>
    /// Reads the keys that the app gave for an issuer. One key that does not count, holds a private part, has no ID or
    /// repeats an ID makes the whole read fail.
    /// </summary>
    /// <param name="jsonWebKeys">The keys that the app gave.</param>
    /// <param name="algorithms">
    /// The algorithms that the issuer may use, with the app's choices and the platform's support already applied.
    /// </param>
    /// <param name="keys">The keys by key ID, letter case included. Empty when the read fails.</param>
    /// <param name="error">What is wrong, naming the key ID, or null when every key counts.</param>
    /// <returns>Whether every key counts.</returns>
    internal static bool TryReadGiven(
        IEnumerable<JsonWebKey> jsonWebKeys,
        IReadOnlySet<string> algorithms,
        out IReadOnlyDictionary<string, IssuerKey> keys,
        [NotNullWhen(false)] out string? error)
    {
        keys = ReadOnlyDictionary<string, IssuerKey>.Empty;
        error = string.Empty;
        return false;
    }
}
