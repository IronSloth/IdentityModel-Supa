using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Remembers used DPoP proofs in memory, for an API that runs as one copy. Threads can share it.</summary>
/// <param name="clock">The app's clock. It decides when a proof has been held long enough.</param>
internal sealed class SingleCopyProofRecord(TimeProvider clock) : IDPoPProofRecord
{
    private readonly Lock _lock = new();
    private readonly HashSet<string> _proofs = new(StringComparer.Ordinal);

    /// <summary>The same proofs, with the one that leaves first in front, so dropping old ones never reads the others.</summary>
    private readonly PriorityQueue<string, DateTimeOffset> _byEnd = new();

    /// <summary>
    /// How many proofs are in memory. A proof whose time is over leaves the memory with the next call of
    /// <see cref="TryAddAsync"/> at the latest.
    /// </summary>
    internal int Count
    {
        get
        {
            lock (_lock)
            {
                return _proofs.Count;
            }
        }
    }

    /// <inheritdoc/>
    public ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct)
    {
        lock (_lock)
        {
            DateTimeOffset now = clock.GetUtcNow();
            while (_byEnd.TryPeek(out string? oldest, out DateTimeOffset end) && end <= now)
            {
                _byEnd.Dequeue();
                _proofs.Remove(oldest);
            }

            bool isNew = _proofs.Add(proofId);
            if (isNew)
            {
                _byEnd.Enqueue(proofId, now + keepFor);
            }

            return ValueTask.FromResult(isNew);
        }
    }
}
