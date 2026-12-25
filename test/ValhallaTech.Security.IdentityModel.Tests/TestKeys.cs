using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Makes JSON Web Keys for tests, without the library.</summary>
internal static class TestKeys
{
    /// <summary>The object identifier of the curve secp256k1, which has no name in .NET.</summary>
    internal const string Secp256k1 = "1.3.132.0.10";

    private static readonly Lazy<RSAParameters> s_rsa2048 = new(() => MakeRsa(2048));
    private static readonly Lazy<RSAParameters> s_rsa3072 = new(() => MakeRsa(3072));

    /// <summary>Makes a new key pair on P-384.</summary>
    internal static ECDsa NewP384() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    /// <summary>Writes the public part of an EC key. Without an ID or an algorithm, that member is left out.</summary>
    internal static JsonObject Public(ECDsa key, string? keyId, string? algorithm)
    {
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
        return Named(
            new JsonObject
            {
                ["kty"] = "EC",
                ["crv"] = $"P-{key.KeySize}",
                ["x"] = Encode(parameters.Q.X),
                ["y"] = Encode(parameters.Q.Y),
                ["use"] = "sig",
            },
            keyId,
            algorithm);
    }

    /// <summary>Writes an EC key with its private part.</summary>
    internal static JsonObject Private(ECDsa key, string? keyId, string? algorithm) =>
        Public(key, keyId, algorithm).With("d", Encode(key.ExportParameters(includePrivateParameters: true).D));

    /// <summary>Writes the public part of a new EC key.</summary>
    internal static JsonObject NewPublic(ECCurve curve, string? keyId, string? algorithm)
    {
        using var key = ECDsa.Create(curve);
        return Public(key, keyId, algorithm);
    }

    /// <summary>Writes the public part of a new P-384 key for <c>ES384</c>.</summary>
    internal static JsonObject NewPublic(string? keyId) =>
        NewPublic(ECCurve.NamedCurves.nistP384, keyId, SigningAlgorithms.ES384);

    /// <summary>Writes the public part of an RSA key. Every key of one size is the same key.</summary>
    internal static JsonObject PublicRsa(int size, string? keyId, string? algorithm)
    {
        RSAParameters parameters = RsaOf(size);
        return Named(
            new JsonObject
            {
                ["kty"] = "RSA",
                ["n"] = Encode(parameters.Modulus),
                ["e"] = Encode(parameters.Exponent),
                ["use"] = "sig",
            },
            keyId,
            algorithm);
    }

    /// <summary>Writes an RSA key with its private part.</summary>
    internal static JsonObject PrivateRsa(int size, string? keyId, string? algorithm)
    {
        RSAParameters parameters = RsaOf(size);
        return PublicRsa(size, keyId, algorithm)
            .With("d", Encode(parameters.D))
            .With("p", Encode(parameters.P))
            .With("q", Encode(parameters.Q))
            .With("dp", Encode(parameters.DP))
            .With("dq", Encode(parameters.DQ))
            .With("qi", Encode(parameters.InverseQ));
    }

    /// <summary>
    /// Writes a key of random bytes, for the kinds in which any bytes of the right length look like a key.
    /// </summary>
    internal static JsonObject Random(
        string kind,
        string? keyId,
        string? algorithm,
        params (string Name, int Length)[] parts)
    {
        var jwk = new JsonObject { ["kty"] = kind, ["use"] = "sig" };
        foreach ((string name, int length) in parts)
        {
            jwk[name] = Encode(RandomNumberGenerator.GetBytes(length));
        }

        return Named(jwk, keyId, algorithm);
    }

    /// <summary>Changes one member of a key.</summary>
    internal static JsonObject With(this JsonObject jwk, string name, JsonNode? value)
    {
        jwk[name] = value;
        return jwk;
    }

    /// <summary>Reads the key as the type that the library takes.</summary>
    internal static JsonWebKey ToJsonWebKey(this JsonObject jwk) => new(jwk.ToJsonString());

    /// <summary>Encodes bytes as base64url. Null gives empty text.</summary>
    internal static string Encode(byte[]? bytes) => Base64Url.EncodeToString(bytes);

    private static JsonObject Named(JsonObject jwk, string? keyId, string? algorithm)
    {
        if (keyId is not null)
        {
            jwk["kid"] = keyId;
        }

        if (algorithm is not null)
        {
            jwk["alg"] = algorithm;
        }

        return jwk;
    }

    private static RSAParameters RsaOf(int size) => size == 2048 ? s_rsa2048.Value : s_rsa3072.Value;

    private static RSAParameters MakeRsa(int size)
    {
        using var key = RSA.Create(size);
        return key.ExportParameters(includePrivateParameters: true);
    }
}
