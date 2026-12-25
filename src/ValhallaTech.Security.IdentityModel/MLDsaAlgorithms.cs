using System;
using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>The house algorithms that sign with an ML-DSA key.</summary>
internal static class MLDsaAlgorithms
{
    /// <summary>
    /// Finds the parameter set with this name, or gives null when no house algorithm has it. JSON Web Keys and .NET use
    /// the same names.
    /// </summary>
    internal static MLDsaAlgorithm? WithName(string? name) => name switch
    {
        SigningAlgorithms.MLDsa65 => MLDsaAlgorithm.MLDsa65,
        SigningAlgorithms.MLDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => null,
    };

    /// <summary>Stops when the platform does not support ML-DSA.</summary>
    /// <exception cref="PlatformNotSupportedException">The message names the algorithm.</exception>
    internal static void ThrowIfNotSupported(string algorithm, bool isSupported)
    {
        if (!isSupported)
        {
            throw new PlatformNotSupportedException($"{algorithm} is not supported on this platform.");
        }
    }
}
