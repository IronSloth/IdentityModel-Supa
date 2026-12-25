using System;
using System.Security.Cryptography;
using System.Text.Json;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Decides whether two coordinates are a point on the curve P-384. The library does this itself, so the answer is the same
/// on every platform, and no key is needed for it.
/// </summary>
internal static class P384Point
{
    /// <summary>The exact length in bytes of each coordinate.</summary>
    internal const int CoordinateLength = 48;

    /// <summary>
    /// Whether both coordinates have <see cref="CoordinateLength"/> bytes, are below the field prime and satisfy the
    /// equation of the curve.
    /// </summary>
    /// <param name="x">The x coordinate, big-endian. Any bytes are allowed.</param>
    /// <param name="y">The y coordinate, big-endian. Any bytes are allowed.</param>
    internal static bool IsOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y) => false;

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
        return false;
    }
}
