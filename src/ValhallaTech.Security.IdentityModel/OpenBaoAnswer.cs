using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Reads what OpenBao's transit secrets engine answers to the two requests that the library sends: read a key, and sign.
/// It sends nothing itself.
/// </summary>
internal static class OpenBaoAnswer
{
    /// <summary>
    /// Reads the answer to a request for a key. The key counts when its <c>type</c> is <c>ecdsa-p384</c>,
    /// <c>ecdsa-p521</c>, <c>mldsa-65</c> or <c>mldsa-87</c>, every version in the answer has a public key of that kind,
    /// and the latest version is among them.
    /// </summary>
    /// <param name="answer">The JSON text that OpenBao sent. Any text is allowed.</param>
    /// <param name="key">The public details of the key, or null when the key does not count.</param>
    /// <param name="error">
    /// What is wrong, without the key's name, which the caller adds. Null when the key counts.
    /// </param>
    /// <returns>Whether the key counts.</returns>
    internal static bool TryReadKey(
        string answer,
        [NotNullWhen(true)] out OpenBaoKeyDetails? key,
        [NotNullWhen(false)] out string? error)
    {
        key = null;
        if (!TryReadData(answer, out JsonElement data))
        {
            error = "OpenBao's answer is not the JSON text of a key";
            return false;
        }

        if (AlgorithmOf(StrictJson.ReadText(data, "type")) is not string algorithm)
        {
            error = "its type is not ecdsa-p384, ecdsa-p521, mldsa-65 or mldsa-87";
            return false;
        }

        if (!StrictJson.TryReadMember(data, "keys", JsonValueKind.Object, out JsonElement versions)
            || !StrictJson.TryReadMember(data, "latest_version", JsonValueKind.Number, out JsonElement latest)
            || !latest.TryGetInt32(out int latestVersion))
        {
            error = "OpenBao's answer does not say which versions the key has";
            return false;
        }

        var publicKeys = new Dictionary<int, JsonWebKey>();
        foreach (JsonProperty version in versions.EnumerateObject())
        {
            if (!int.TryParse(version.Name, NumberStyles.None, CultureInfo.InvariantCulture, out int number)
                || ReadPublicKey(StrictJson.ReadText(version.Value, "public_key"), algorithm) is not JsonWebKey publicKey
                || !publicKeys.TryAdd(number, publicKey))
            {
                error = $"OpenBao's answer has a version without a public key for {algorithm}, or has one twice";
                return false;
            }
        }

        if (!publicKeys.ContainsKey(latestVersion))
        {
            error = "OpenBao's answer does not have the public key of the latest version";
            return false;
        }

        key = new OpenBaoKeyDetails(algorithm, latestVersion, publicKeys);
        error = null;
        return true;
    }

    /// <summary>
    /// Reads the answer to a request for a signature with <c>marshaling_algorithm=jws</c>. OpenBao writes the signature as
    /// <c>vault:v</c>, the key version, a colon, and base64url text without padding.
    /// </summary>
    /// <param name="answer">The JSON text that OpenBao sent. Any text is allowed.</param>
    /// <param name="algorithm">
    /// The house algorithm of the key. It decides the length of the signature: 96 bytes for <c>ES384</c>, 132 for
    /// <c>ES512</c>, 3,309 for <c>ML-DSA-65</c> and 4,627 for <c>ML-DSA-87</c>.
    /// </param>
    /// <param name="version">The key version that was asked to sign. The answer must be from the same one.</param>
    /// <param name="signature">
    /// The signature as a signed token holds it, or null when the answer has another form, version or length.
    /// </param>
    /// <param name="error">What is wrong, without any text from the answer, or null when the signature is right.</param>
    /// <returns>Whether the answer holds a signature of the right form, version and length.</returns>
    internal static bool TryReadSignature(
        string answer,
        string algorithm,
        int version,
        [NotNullWhen(true)] out byte[]? signature,
        [NotNullWhen(false)] out string? error)
    {
        signature = null;
        string prefix = $"vault:v{version}:";
        if (!TryReadData(answer, out JsonElement data)
            || StrictJson.ReadText(data, "signature") is not string text
            || !text.StartsWith(prefix, StringComparison.Ordinal)
            || !TryDecode(text[prefix.Length..], out byte[] bytes))
        {
            error = "OpenBao's answer does not have a signature of the right form and version";
            return false;
        }

        if (bytes.Length != SignatureLengthOf(algorithm))
        {
            error = $"OpenBao's signature does not have the length of one for {algorithm}";
            return false;
        }

        signature = bytes;
        error = null;
        return true;
    }

    private static string? AlgorithmOf(string? type) => type switch
    {
        "ecdsa-p384" => SigningAlgorithms.ES384,
        "ecdsa-p521" => SigningAlgorithms.ES512,
        "mldsa-65" => SigningAlgorithms.MLDsa65,
        "mldsa-87" => SigningAlgorithms.MLDsa87,
        _ => null,
    };

    /// <summary>Gives the length in bytes, or null for an algorithm that is not a house algorithm.</summary>
    private static int? SignatureLengthOf(string algorithm) =>
        MLDsaAlgorithms.WithName(algorithm)?.SignatureSizeInBytes ?? 2 * EcAlgorithm.WithName(algorithm)?.CoordinateLength;

    private static bool TryReadData(string answer, out JsonElement data)
    {
        data = default;
        return StrictJson.TryReadObject(Encoding.UTF8.GetBytes(answer), out JsonElement json)
            && StrictJson.TryReadMember(json, "data", JsonValueKind.Object, out data);
    }

    /// <summary>Reads a public key as OpenBao writes it: PEM text for an EC key, and base64 text for an ML-DSA key.</summary>
    /// <returns>The key, or null when the text is no public key for the algorithm.</returns>
    private static JsonWebKey? ReadPublicKey(string? text, string algorithm)
    {
        if (text is null)
        {
            return null;
        }

        try
        {
            JsonWebKey jwk = EcAlgorithm.WithName(algorithm) is EcAlgorithm ec
                ? JwkParts.ReadPublicPem(text, ec)
                : JwkParts.ReadPublicMLDsa(text, algorithm);
            jwk.Alg = algorithm;
            jwk.Use = JsonWebKeyUseNames.Sig;
            jwk.Kid = JwkParts.Encode(jwk.ComputeJwkThumbprint());
            return jwk;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Decodes base64url text in its shortest form, which has no padding and no white space.</summary>
    private static bool TryDecode(string text, out byte[] bytes)
    {
        try
        {
            bytes = Base64Url.DecodeFromChars(text);
            return Base64Url.EncodeToString(bytes) == text;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }
}

/// <summary>What the library keeps about a key in OpenBao. All of it is public.</summary>
/// <param name="Algorithm">The one house algorithm that the key counts for.</param>
/// <param name="LatestVersion">The version that signs. <paramref name="PublicKeys"/> holds it.</param>
/// <param name="PublicKeys">
/// The public key of each version that OpenBao gave, by version. Each has its RFC 7638 thumbprint as <c>kid</c>, and its
/// <c>alg</c> and <c>use</c>.
/// </param>
internal sealed record OpenBaoKeyDetails(
    string Algorithm,
    int LatestVersion,
    IReadOnlyDictionary<int, JsonWebKey> PublicKeys);
