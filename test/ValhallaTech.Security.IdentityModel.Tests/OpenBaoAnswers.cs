using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Writes answers of OpenBao's transit secrets engine, with the members that version 2.7.4 sends.</summary>
internal static class OpenBaoAnswers
{
    /// <summary>For each house algorithm, OpenBao's name for the kind of key and the length of a signature in bytes.</summary>
    internal static readonly Dictionary<string, (string Type, int SignatureLength)> s_kinds = new()
    {
        [SigningAlgorithms.ES384] = ("ecdsa-p384", 96),
        [SigningAlgorithms.ES512] = ("ecdsa-p521", 132),
        [SigningAlgorithms.MLDsa65] = ("mldsa-65", 3309),
        [SigningAlgorithms.MLDsa87] = ("mldsa-87", 4627),
    };

    /// <summary>Writes the answer to a request for a key.</summary>
    /// <param name="type">OpenBao's name for the kind of key.</param>
    /// <param name="latestVersion">The latest version.</param>
    /// <param name="versions">The public key of each version that OpenBao gives out.</param>
    internal static JsonObject Key(string type, int latestVersion, params (int Version, string PublicKey)[] versions)
    {
        var keys = new JsonObject();
        foreach ((int version, string publicKey) in versions)
        {
            keys[$"{version}"] = new JsonObject
            {
                ["certificate_chain"] = string.Empty,
                ["creation_time"] = "2026-12-25T04:20:23.3609241-05:00",
                ["name"] = type,
                ["public_key"] = publicKey,
            };
        }

        return Answer(new JsonObject
        {
            ["exportable"] = false,
            ["keys"] = keys,
            ["latest_version"] = latestVersion,
            ["min_available_version"] = 0,
            ["min_decryption_version"] = 1,
            ["min_encryption_version"] = 0,
            ["name"] = "orders",
            ["supports_signing"] = true,
            ["type"] = type,
        });
    }

    /// <summary>Writes the answer to a request for a signature.</summary>
    /// <param name="signature">The signature member, which is text in every good answer.</param>
    internal static JsonObject Signature(JsonNode? signature) =>
        Answer(new JsonObject { ["key_version"] = 1, ["signature"] = signature });

    /// <summary>Writes the signature member as OpenBao does.</summary>
    internal static string SignatureText(int version, byte[] signature) => $"vault:v{version}:{TestKeys.Encode(signature)}";

    /// <summary>Makes a public key of the kind that a house algorithm needs, as OpenBao writes it.</summary>
    internal static string NewPublicKey(string algorithm) => algorithm switch
    {
        SigningAlgorithms.ES384 => NewPem(ECCurve.NamedCurves.nistP384),
        SigningAlgorithms.ES512 => NewPem(ECCurve.NamedCurves.nistP521),
        SigningAlgorithms.MLDsa65 => RandomBase64(1952),
        SigningAlgorithms.MLDsa87 => RandomBase64(2592),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "This is no house algorithm."),
    };

    /// <summary>Makes a public EC key as PEM text.</summary>
    internal static string NewPem(ECCurve curve)
    {
        using var key = ECDsa.Create(curve);
        return key.ExportSubjectPublicKeyInfoPem();
    }

    /// <summary>
    /// Makes random bytes as base64 text. Any bytes of the right length are a public ML-DSA key.
    /// </summary>
    internal static string RandomBase64(int length) => Convert.ToBase64String(RandomNumberGenerator.GetBytes(length));

    private static JsonObject Answer(JsonObject data) => new()
    {
        ["request_id"] = "343cecea-2c18-b673-6a71-5bf70ea429b2",
        ["lease_id"] = string.Empty,
        ["renewable"] = false,
        ["lease_duration"] = 0,
        ["data"] = data,
        ["wrap_info"] = null,
        ["warnings"] = null,
        ["auth"] = null,
    };
}
