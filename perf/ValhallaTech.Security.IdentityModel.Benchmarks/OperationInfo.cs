using System;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>What the report says about an operation, and how to set it up.</summary>
/// <param name="Name">The name in the report.</param>
/// <param name="HasLimit">
/// Whether the library has to be about as fast as Microsoft.IdentityModel. False when Microsoft.IdentityModel cannot do the
/// same. The time is then only recorded.
/// </param>
/// <param name="CreateAsync">Makes the keys, the tokens and the settings of the operation.</param>
internal sealed record OperationInfo(string Name, bool HasLimit, Func<Task<Operation>> CreateAsync)
{
    /// <summary>Whether this system can run the operation. Only ML-DSA can be missing.</summary>
    internal bool IsSupported { get; init; } = true;

    /// <summary>What a reader of the time has to know, or empty text.</summary>
    internal string Note { get; init; } = string.Empty;
}
