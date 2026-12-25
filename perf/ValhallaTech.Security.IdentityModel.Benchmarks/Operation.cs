using System;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>One operation of the speed report, ready to run.</summary>
/// <param name="RunLibrary">Runs it once with the library.</param>
/// <param name="ProveAsync">
/// Shows, before any timing, that the operation does its work and that both sides give the same result. It throws when they
/// do not.
/// </param>
internal sealed record Operation(Func<Task> RunLibrary, Func<Task> ProveAsync)
{
    /// <summary>
    /// Runs it once with Microsoft.IdentityModel alone. Null for an operation that is only recorded.
    /// </summary>
    internal Func<Task>? RunMicrosoft { get; init; }

    /// <summary>
    /// Makes what the next runs use up. It gets the number of those runs. Null when a run uses up nothing.
    /// </summary>
    internal Action<int>? Prepare { get; init; }
}
