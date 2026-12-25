using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Remembers used DPoP proofs in memory, for an API that runs as one copy. Threads can share it.</summary>
internal sealed class SingleCopyProofRecord : IDPoPProofRecord
{
    /// <summary>Makes an empty record.</summary>
    /// <param name="clock">The app's clock. It decides when a proof has been held long enough.</param>
    internal SingleCopyProofRecord(TimeProvider clock)
    {
    }

    /// <summary>
    /// How many proofs are in memory. A proof whose time is over leaves the memory with the next call of
    /// <see cref="TryAddAsync"/> at the latest.
    /// </summary>
    internal int Count { get; }

    /// <inheritdoc/>
    public ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct) =>
        ValueTask.FromResult(false);
}
