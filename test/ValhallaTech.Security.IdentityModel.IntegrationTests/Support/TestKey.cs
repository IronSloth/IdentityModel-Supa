using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// A key pair made and used with .NET's own cryptography only, so that no test depends on the code it tests. It can have
/// an algorithm that the library refuses.
/// </summary>
internal sealed class TestKey : IDisposable
{
    /// <summary>An <see cref="ECDsa"/>, <see cref="RSA"/> or <see cref="MLDsa"/> key.</summary>
    private readonly IDisposable _key;

    private TestKey(string id, string algorithm, IDisposable key)
    {
        Id = id;
        Algorithm = algorithm;
        _key = key;
    }

    /// <summary>The key's <c>kid</c>.</summary>
    public string Id { get; }

    /// <summary>The key's <c>alg</c>.</summary>
    public string Algorithm { get; }

    /// <summary>Makes a new random key of the kind that <paramref name="algorithm"/> needs.</summary>
    public static TestKey Create(string id, string algorithm, int rsaBits = 3072) => new(id, algorithm, algorithm switch
    {
        "ES256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        "ES256K" => ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256k1")),
        "ES384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        "ES512" => ECDsa.Create(ECCurve.NamedCurves.nistP521),
        "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512" => RSA.Create(rsaBits),
        "ML-DSA-44" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44),
        "ML-DSA-65" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65),
        "ML-DSA-87" => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "No test key has this algorithm."),
    });

    /// <summary>
    /// Signs data. An RSA key signs with <paramref name="algorithm"/>, because it can use several. Every other key always
    /// signs with its own.
    /// </summary>
    public byte[] Sign(byte[] data, string algorithm) => _key switch
    {
        ECDsa ec => ec.SignData(data, HashOf(Algorithm)),
        RSA rsa => rsa.SignData(
            data,
            HashOf(algorithm),
            algorithm.StartsWith("PS", StringComparison.Ordinal) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1),
        MLDsa mlDsa => mlDsa.SignData(data),
        _ => throw new InvalidOperationException("Unknown kind of key."),
    };

    /// <summary>Writes the public key as DER bytes. ML-DSA keys are not supported.</summary>
    public byte[] PublicDer() => ((AsymmetricAlgorithm)_key).ExportSubjectPublicKeyInfo();

    /// <summary>Writes the public key as a new JWK with <c>kid</c>, <c>alg</c> and <c>use</c>. Tests may change it.</summary>
    public JsonObject PublicJwk()
    {
        JsonObject jwk = _key switch
        {
            ECDsa ec => EcJwk(ec.ExportParameters(includePrivateParameters: false), CurveOf(Algorithm)),
            RSA rsa => RsaJwk(rsa.ExportParameters(includePrivateParameters: false)),
            MLDsa mlDsa => new() { ["kty"] = "AKP", ["pub"] = Encode(mlDsa.ExportMLDsaPublicKey()) },
            _ => throw new InvalidOperationException("Unknown kind of key."),
        };
        jwk["kid"] = Id;
        jwk["alg"] = Algorithm;
        jwk["use"] = "sig";

        return jwk;
    }

    /// <summary>Writes the whole key as a new JWK, for a signer outside .NET. RSA keys are not supported.</summary>
    public JsonObject PrivateJwk()
    {
        JsonObject jwk = PublicJwk();
        if (_key is MLDsa mlDsa)
        {
            jwk["priv"] = Encode(mlDsa.ExportMLDsaPrivateSeed());
        }
        else
        {
            // D is never null here, because the private part was asked for.
            jwk["d"] = Encode(((ECDsa)_key).ExportParameters(includePrivateParameters: true).D!);
        }

        return jwk;
    }

    /// <summary>Hands the key to the library, which then chooses the key ID. RSA keys are not supported.</summary>
    public SigningKey ToSigningKey() =>
        _key is MLDsa mlDsa ? SigningKey.FromMLDsa(mlDsa) : SigningKey.FromECDsa((ECDsa)_key, Algorithm);

    /// <summary>Makes a self-signed certificate for an EC key, valid for a day on both sides of a time.</summary>
    public X509Certificate2 CreateCertificate(DateTimeOffset now) =>
        new CertificateRequest("CN=untrusted.test", (ECDsa)_key, HashOf(Algorithm))
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

    /// <inheritdoc/>
    public void Dispose() => _key.Dispose();

    // An exported public key always has the values that are read with "!" below.
    private static JsonObject EcJwk(ECParameters key, string curve) =>
        new() { ["kty"] = "EC", ["crv"] = curve, ["x"] = Encode(key.Q.X!), ["y"] = Encode(key.Q.Y!) };

    private static JsonObject RsaJwk(RSAParameters key) =>
        new() { ["kty"] = "RSA", ["n"] = Encode(key.Modulus!), ["e"] = Encode(key.Exponent!) };

    private static string Encode(byte[] data) => Base64Url.EncodeToString(data);

    private static string CurveOf(string algorithm) => algorithm switch
    {
        "ES256" => "P-256",
        "ES256K" => "secp256k1",
        "ES384" => "P-384",
        "ES512" => "P-521",
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "This algorithm has no curve."),
    };

    private static HashAlgorithmName HashOf(string algorithm) => algorithm switch
    {
        "ES256" or "ES256K" or "RS256" or "PS256" => HashAlgorithmName.SHA256,
        "ES384" or "RS384" or "PS384" => HashAlgorithmName.SHA384,
        "ES512" or "RS512" or "PS512" => HashAlgorithmName.SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "This algorithm has no hash."),
    };
}
