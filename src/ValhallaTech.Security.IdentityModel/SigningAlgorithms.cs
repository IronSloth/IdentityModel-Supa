namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The names of the algorithms that sign house tokens, as they are written in a token's <c>alg</c> header.
/// </summary>
public static class SigningAlgorithms
{
    /// <summary>ECDSA on P-384 with SHA-384. This is the default.</summary>
    public const string ES384 = "ES384";

    /// <summary>ECDSA on P-521 with SHA-512. An app must allow it by name, for making and for checking.</summary>
    public const string ES512 = "ES512";

    /// <summary>
    /// ML-DSA with the parameter set 65. An app must allow it by name, for making and for checking, and the platform
    /// must support it.
    /// </summary>
    public const string MLDsa65 = "ML-DSA-65";

    /// <summary>
    /// ML-DSA with the parameter set 87. An app must allow it by name, for making and for checking, and the platform
    /// must support it.
    /// </summary>
    public const string MLDsa87 = "ML-DSA-87";
}
