using System;
using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Reads the parts of a JSON Web Key, and gets them from a public key in another form. When the parts or the text do not
/// make a key, every import here throws a <see cref="CryptographicException"/>, on every platform.
/// </summary>
internal static class JwkParts
{
    private const int MinRsaBits = 3072;
    private const int MinRsaExponent = 65537;
    private const int MaxRsaExponentBits = 256;

    /// <summary>
    /// Gives the one house algorithm of the key's kind, or null when it has none. An EC key gets it from its curve. An
    /// ML-DSA key must name it, because RFC 9964 requires <c>alg</c> there.
    /// </summary>
    internal static string? HouseAlgorithmOf(JsonWebKey jwk) => jwk.Kty switch
    {
        JsonWebAlgorithmsKeyTypes.EllipticCurve => EcAlgorithm.OnCurve(jwk.Crv)?.Name,
        JsonWebAlgorithmsKeyTypes.Akp => MLDsaAlgorithms.WithName(jwk.Alg)?.Name,
        _ => null,
    };

    /// <summary>Whether the key holds any member that only a private or symmetric key has.</summary>
    internal static bool HasPrivatePart(JsonWebKey jwk) =>
        (jwk.D ?? jwk.P ?? jwk.Q ?? jwk.DP ?? jwk.DQ ?? jwk.QI ?? jwk.K ?? jwk.Priv) is not null || jwk.Oth.Count > 0;

    /// <summary>Whether the key's <c>use</c> and <c>key_ops</c>, when present, allow <c>sign</c> or <c>verify</c>.</summary>
    internal static bool IsFor(JsonWebKey jwk, string operation) =>
        jwk.Use is null or JsonWebKeyUseNames.Sig && (jwk.KeyOps.Count == 0 || jwk.KeyOps.Contains(operation));

    /// <summary>Reads the public part of a P-384 or P-521 key, and its private part when that is asked for.</summary>
    internal static ECDsa ImportEC(JsonWebKey jwk, bool withPrivatePart) => Import(() =>
    {
        EcAlgorithm algorithm = EcAlgorithm.OnCurve(jwk.Crv) ?? throw new CryptographicException("The curve is unknown.");
        var parameters = new ECParameters
        {
            Curve = algorithm.Curve,
            Q = { X = Decode(jwk.X), Y = Decode(jwk.Y) },
            D = withPrivatePart ? Decode(jwk.D) : null,
        };

        return parameters.Q.X.Length == algorithm.CoordinateLength
            ? ECDsa.Create(parameters)
            : throw new CryptographicException("The coordinates have the wrong length.");
    });

    /// <summary>
    /// Says why a key is not one for encrypted tokens, apart from its coordinates and its private part. Null means that it
    /// is one.
    /// </summary>
    internal static string? FindEncryptionProblem(JsonWebKey jwk)
    {
        if (jwk.Kty != JsonWebAlgorithmsKeyTypes.EllipticCurve
            || jwk.Crv != P384Point.CurveName
            || jwk.Alg != HouseEncryption.Algorithm)
        {
            return $"only a key on {P384Point.CurveName} for {HouseEncryption.Algorithm} counts";
        }

        return jwk.Use is null or JsonWebKeyUseNames.Enc
            && (jwk.KeyOps.Count == 0 || jwk.KeyOps.Contains("deriveKey") || jwk.KeyOps.Contains("deriveBits"))
                ? null
                : $"its use '{jwk.Use}' or its key_ops do not allow key agreement";
    }

    /// <summary>Reads the public part of a P-384 key for encrypted tokens.</summary>
    internal static ECPoint ReadP384Point(JsonWebKey jwk) => Import(() =>
    {
        var point = new ECPoint { X = Decode(jwk.X), Y = Decode(jwk.Y) };

        return P384Point.IsOnCurve(point.X, point.Y)
            ? point
            : throw new CryptographicException("The coordinates are not a point on the curve.");
    });

    /// <summary>Reads a P-384 key for encrypted tokens with its private part.</summary>
    internal static ECDiffieHellman ImportECDiffieHellman(JsonWebKey jwk) => Import(() =>
    {
        ECPoint point = ReadP384Point(jwk);
        byte[] privatePart = Decode(jwk.D);
        try
        {
            // .NET refuses a private part that is missing or not as long as a coordinate.
            return ECDiffieHellman.Create(
                new ECParameters { Curve = ECCurve.NamedCurves.nistP384, Q = point, D = privatePart });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privatePart);
        }
    });

    /// <summary>
    /// Reads the public part of an RSA key of 3072 bits or more. FIPS 186-5 requires that its exponent is odd, above 2^16
    /// and below 2^256.
    /// </summary>
    internal static RSA ImportPublicRsa(JsonWebKey jwk) => Import(() =>
    {
        byte[] modulus = Decode(jwk.N);
        if (modulus is not [not 0, ..] || ToNumber(modulus).GetBitLength() < MinRsaBits)
        {
            throw new CryptographicException("The key is too short.");
        }

        byte[] exponent = Decode(jwk.E);
        BigInteger number = ToNumber(exponent);

        return !number.IsEven && number >= MinRsaExponent && number.GetBitLength() <= MaxRsaExponentBits
            ? RSA.Create(new RSAParameters { Modulus = modulus, Exponent = exponent })
            : throw new CryptographicException("The public exponent is not allowed.");
    });

    /// <summary>Reads the public part of an ML-DSA key.</summary>
    internal static MLDsa ImportPublicMLDsa(JsonWebKey jwk, MLDsaAlgorithm algorithm) =>
        Import(() => MLDsa.ImportMLDsaPublicKey(algorithm, Decode(jwk.Pub)));

    /// <summary>Reads an ML-DSA key from its seed. Its public part must belong to that seed.</summary>
    internal static MLDsa ImportPrivateMLDsa(JsonWebKey jwk, MLDsaAlgorithm algorithm) => Import(() =>
    {
        var key = MLDsa.ImportMLDsaPrivateSeed(algorithm, Decode(jwk.Priv));
        if (key.ExportMLDsaPublicKey().AsSpan().SequenceEqual(Decode(jwk.Pub)))
        {
            return key;
        }

        key.Dispose();
        throw new CryptographicException("The public part does not belong to the private part.");
    });

    /// <summary>Gets the parts of a public EC key from PEM text. The key must be on the curve of the algorithm.</summary>
    internal static JsonWebKey ReadPublicPem(string pem, EcAlgorithm algorithm) => Import(() =>
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(pem);
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);

        return pem.AsSpan()[PemEncoding.Find(pem).Label] is "PUBLIC KEY" && algorithm.IsOn(parameters.Curve)
            ? new JsonWebKey
            {
                Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve,
                Crv = algorithm.CurveName,
                X = Encode(parameters.Q.X),
                Y = Encode(parameters.Q.Y),
            }
            : throw new CryptographicException("The text is not a public key on the right curve.");
    });

    /// <summary>
    /// Gets the parts of a public ML-DSA key from base64 text. Any bytes of the right length are such a key, so this also
    /// works on a platform without ML-DSA.
    /// </summary>
    internal static JsonWebKey ReadPublicMLDsa(string base64, string algorithm) => Import(() =>
    {
        byte[] key = Convert.FromBase64String(base64);

        return key.Length == MLDsaAlgorithms.WithName(algorithm)?.PublicKeySizeInBytes
            ? new JsonWebKey { Kty = JsonWebAlgorithmsKeyTypes.Akp, Alg = algorithm, Pub = Encode(key) }
            : throw new CryptographicException("The key has the wrong length.");
    });

    /// <summary>Encodes a part of a key as base64url. Null gives empty text.</summary>
    internal static string Encode(byte[]? part) => Base64Url.EncodeToString(part);

    /// <summary>Decodes a part of a key. A missing part gives no bytes, which no import accepts.</summary>
    private static byte[] Decode(string? part) => Base64Url.DecodeFromChars(part);

    private static BigInteger ToNumber(byte[] part) => new(part, isUnsigned: true, isBigEndian: true);

    private static TKey Import<TKey>(Func<TKey> import)
    {
        try
        {
            return import();
        }
        catch (Exception e) when (e is FormatException or ArgumentException or PlatformNotSupportedException)
        {
            // Windows gives a PlatformNotSupportedException for a point that is not on the curve.
            throw new CryptographicException("The parts do not make a key.", e);
        }
    }
}
