using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>A house algorithm that signs with an elliptic curve key, and the one curve that it uses.</summary>
/// <param name="Name">The algorithm's name in <see cref="SigningAlgorithms"/>.</param>
/// <param name="CurveName">The curve's name in a JSON Web Key.</param>
/// <param name="Curve">The curve.</param>
/// <param name="CoordinateLength">The length in bytes of <c>x</c>, <c>y</c> and <c>d</c> in a JSON Web Key.</param>
internal sealed record EcAlgorithm(string Name, string CurveName, ECCurve Curve, int CoordinateLength)
{
    private static readonly EcAlgorithm s_es384 = new(SigningAlgorithms.ES384, "P-384", ECCurve.NamedCurves.nistP384, 48);
    private static readonly EcAlgorithm s_es512 = new(SigningAlgorithms.ES512, "P-521", ECCurve.NamedCurves.nistP521, 66);

    /// <summary>Finds the algorithm with this name, or gives null when no house algorithm of this kind has it.</summary>
    internal static EcAlgorithm? WithName(string name) => name switch
    {
        SigningAlgorithms.ES384 => s_es384,
        SigningAlgorithms.ES512 => s_es512,
        _ => null,
    };

    /// <summary>Finds the algorithm that uses this curve, or gives null when no house algorithm does.</summary>
    internal static EcAlgorithm? OnCurve(string? curveName) => curveName switch
    {
        "P-384" => s_es384,
        "P-521" => s_es512,
        _ => null,
    };

    /// <summary>
    /// Whether a key's curve is the one of this algorithm. Another curve can have the same size, so the curve's own
    /// identifier decides.
    /// </summary>
    internal bool IsOn(ECCurve curve) => curve.IsNamed && curve.Oid.Value == Curve.Oid.Value;
}
