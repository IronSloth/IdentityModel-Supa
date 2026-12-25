using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Decides whether two coordinates are a point on the curve P-384. The library does this itself, so the answer is the same
/// on every platform, and no key is needed for it.
/// </summary>
internal static class P384Point
{
    /// <summary>The exact length in bytes of each coordinate.</summary>
    internal const int CoordinateLength = 48;

    /// <summary>The curve's name in a JSON Web Key.</summary>
    internal const string CurveName = "P-384";

    /// <summary>The field prime p, from SP 800-186 section 3.2.1.4.</summary>
    private static readonly BigInteger s_p = ToNumber(Convert.FromHexString(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"));

    /// <summary>The coefficient b of the curve's equation, from the same section.</summary>
    private static readonly BigInteger s_b = ToNumber(Convert.FromHexString(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"));

    /// <summary>
    /// Whether both coordinates have <see cref="CoordinateLength"/> bytes, are below the field prime and satisfy the
    /// equation of the curve.
    /// </summary>
    /// <param name="x">The x coordinate, big-endian. Any bytes are allowed.</param>
    /// <param name="y">The y coordinate, big-endian. Any bytes are allowed.</param>
    internal static bool IsOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        if (x.Length != CoordinateLength || y.Length != CoordinateLength)
        {
            return false;
        }

        BigInteger numberX = ToNumber(x);
        BigInteger numberY = ToNumber(y);

        // The equation is y^2 = x^3 - 3x + b, modulo p. Both coordinates are public, so ordinary numbers will do.
        return numberX < s_p
            && numberY < s_p
            && ((numberY * numberY) - (((numberX * numberX) - 3) * numberX) - s_b) % s_p == 0;
    }

    /// <summary>
    /// Reads the sender's key from the <c>epk</c> of a token's header: a JSON Web Key with <c>kty</c> <c>EC</c>,
    /// <c>crv</c> <c>P-384</c>, a point for which <see cref="IsOnCurve"/> is true, and no private part.
    /// </summary>
    /// <param name="epk">The value of <c>epk</c>. Any JSON is allowed.</param>
    /// <param name="point">The point, or an empty one when the value is not such a key.</param>
    /// <returns>Whether the value is such a key.</returns>
    internal static bool TryRead(JsonElement epk, out ECPoint point)
    {
        point = default;
        if (epk.ValueKind is not JsonValueKind.Object
            || epk.TryGetProperty("d", out _)
            || StrictJson.ReadText(epk, "kty") != JsonWebAlgorithmsKeyTypes.EllipticCurve
            || StrictJson.ReadText(epk, "crv") != CurveName
            || !StrictBase64Url.TryDecode(StrictJson.ReadText(epk, "x"), out byte[] x)
            || !StrictBase64Url.TryDecode(StrictJson.ReadText(epk, "y"), out byte[] y)
            || !IsOnCurve(x, y))
        {
            return false;
        }

        point = new ECPoint { X = x, Y = y };
        return true;
    }

    /// <summary>
    /// Takes the point out of a key object of the app. Another curve can have the same size, so the curve's own identifier
    /// decides.
    /// </summary>
    /// <param name="parameters">The parameters of the key object.</param>
    /// <exception cref="ArgumentException">The key is not on P-384.</exception>
    internal static ECPoint Of(ECParameters parameters) =>
        parameters.Curve.IsNamed
        && parameters.Curve.Oid.Value == ECCurve.NamedCurves.nistP384.Oid.Value
        && IsOnCurve(parameters.Q.X, parameters.Q.Y)
            ? parameters.Q
            : throw new ArgumentException($"{HouseEncryption.Algorithm} needs a key on {CurveName}.");

    /// <summary>Makes a public key object from a point that is on the curve.</summary>
    /// <returns>The object, for one thread at a time. The caller disposes it.</returns>
    internal static ECDiffieHellman ToKey(ECPoint point) =>
        ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP384, Q = point });

    /// <summary>Writes a point as a JSON Web Key that has no other member.</summary>
    internal static JsonObject Write(ECPoint point) => new()
    {
        ["kty"] = JsonWebAlgorithmsKeyTypes.EllipticCurve,
        ["crv"] = CurveName,
        ["x"] = JwkParts.Encode(point.X),
        ["y"] = JwkParts.Encode(point.Y),
    };

    /// <summary>Gives the RFC 7638 thumbprint of a point, as a key ID.</summary>
    internal static string ThumbprintOf(ECPoint point) =>
        JwkParts.Encode(new JsonWebKey(Write(point).ToJsonString()).ComputeJwkThumbprint());

    private static BigInteger ToNumber(ReadOnlySpan<byte> bytes) => new(bytes, isUnsigned: true, isBigEndian: true);
}
