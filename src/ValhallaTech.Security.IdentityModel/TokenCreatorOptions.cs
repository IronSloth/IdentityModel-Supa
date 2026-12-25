using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>The settings of a <see cref="TokenCreator"/>. It copies them when it is built.</summary>
public sealed class TokenCreatorOptions
{
    /// <summary>
    /// The issuer, written as <c>iss</c> in every token. Required: null, the default, or blank text is refused.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>
    /// The key that signs every token. Required: null, the default, is refused. It stays the app's to dispose.
    /// </summary>
    public SigningKey? SigningKey { get; set; }

    /// <summary>Allows a signing key for <see cref="SigningAlgorithms.ES512"/>. Off by default.</summary>
    public bool AllowES512 { get; set; }

    /// <summary>
    /// Allows a signing key for <see cref="SigningAlgorithms.MLDsa65"/> or <see cref="SigningAlgorithms.MLDsa87"/>, on a
    /// platform that supports ML-DSA. Off by default.
    /// </summary>
    public bool AllowMLDsa { get; set; }

    /// <summary>Whether the platform supports ML-DSA. Only tests set it.</summary>
    internal bool MLDsaIsSupported { get; set; } = MLDsa.IsSupported;
}
