using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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
        if (!StrictJson.TryReadObject(Encoding.UTF8.GetBytes(keySet), out JsonElement json)
            || !json.TryGetProperty("keys", out JsonElement entries)
            || entries.ValueKind is not JsonValueKind.Array)
        {
            return false;
        }

        var read = new Dictionary<string, IssuerKey>(StringComparer.Ordinal);
        foreach (IGrouping<string, JsonElement> sameId in entries.EnumerateArray().GroupBy(ReadKeyId, StringComparer.Ordinal))
        {
            if (sameId.Key.Length > 0
                && sameId.Count() == 1
                && TryReadEntry(sameId.First()) is JsonWebKey jwk
                && TryRead(sameId.Key, jwk, algorithms, out IssuerKey? key, out _))
            {
                read.Add(key.KeyId, key);
            }
        }

        keys = read;
        return true;
    }

    /// <summary>
    /// Reads the keys that the app gave for an issuer. One key that is null, does not count, holds a private part, has no ID
    /// or repeats an ID makes the whole read fail.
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
        var read = new Dictionary<string, IssuerKey>(StringComparer.Ordinal);
        foreach (JsonWebKey jwk in jsonWebKeys)
        {
            if (jwk is null)
            {
                error = "It holds an entry that is null.";
                return false;
            }

            if (string.IsNullOrEmpty(jwk.Kid))
            {
                error = "A key has no key ID (kid).";
                return false;
            }

            if (!TryRead(jwk.Kid, jwk, algorithms, out IssuerKey? key, out string? problem))
            {
                error = $"The key '{jwk.Kid}' cannot check tokens of this issuer: {problem}.";
                return false;
            }

            if (!read.TryAdd(key.KeyId, key))
            {
                error = $"Two keys have the key ID '{key.KeyId}'.";
                return false;
            }
        }

        keys = read;
        error = null;
        return true;
    }

    /// <summary>Gives the entry's key ID, or empty text when it has none that is text.</summary>
    private static string ReadKeyId(JsonElement entry) => StrictJson.ReadText(entry, "kid") ?? string.Empty;

    /// <summary>
    /// Reads one entry of a published set, or gives null when it cannot be read. A <see cref="JsonWebKey"/> does not tell
    /// empty <c>key_ops</c> from missing ones, so an entry with empty ones, which allow nothing, gives null here. It also
    /// reads names without regard to letter case, so an entry gives null when two names differ only in that.
    /// </summary>
    /// <param name="entry">The entry. It is an object, because it has a key ID.</param>
    private static JsonWebKey? TryReadEntry(JsonElement entry)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!entry.EnumerateObject().All(member => names.Add(member.Name)))
        {
            return null;
        }

        try
        {
            var jwk = new JsonWebKey(entry.GetRawText());
            return jwk.KeyOps.Count == 0 && entry.TryGetProperty("key_ops", out _) ? null : jwk;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static bool TryRead(
        string keyId,
        JsonWebKey jwk,
        IReadOnlySet<string> algorithms,
        [NotNullWhen(true)] out IssuerKey? key,
        [NotNullWhen(false)] out string? problem)
    {
        key = null;
        string? algorithm = jwk.Kty == JsonWebAlgorithmsKeyTypes.RSA
            ? algorithms.FirstOrDefault(OutsideProvider.IsAllowed)
            : JwkParts.HouseAlgorithmOf(jwk);

        if (algorithm is null || !algorithms.Contains(algorithm) || (jwk.Alg ?? algorithm) != algorithm)
        {
            problem = "its kind and its alg do not fit an algorithm that this issuer may use";
        }
        else if (JwkParts.HasPrivatePart(jwk))
        {
            problem = "it holds a private part";
        }
        else if (!JwkParts.IsFor(jwk, "verify"))
        {
            problem = "its use or its key_ops do not allow checking signatures";
        }
        else
        {
            try
            {
                key = new IssuerKey(keyId, algorithm, Import(jwk, algorithm));
                key.Key.KeyId = keyId;
                key.Key.CryptoProviderFactory = LibraryCrypto.s_factory;
                problem = null;
                return true;
            }
            catch (CryptographicException e)
            {
                problem = $"its parts do not make a key that is allowed here ({e.Message.TrimEnd('.')})";
            }
        }

        return false;
    }

    private static AsymmetricSecurityKey Import(JsonWebKey jwk, string algorithm)
    {
        if (jwk.Kty == JsonWebAlgorithmsKeyTypes.RSA)
        {
            return new RsaSecurityKey(JwkParts.ImportPublicRsa(jwk));
        }

        return MLDsaAlgorithms.WithName(algorithm) is MLDsaAlgorithm mlDsa
            ? new MlDsaSecurityKey(JwkParts.ImportPublicMLDsa(jwk, mlDsa))
            : new ECDsaSecurityKey(JwkParts.ImportEC(jwk, withPrivatePart: false));
    }
}
