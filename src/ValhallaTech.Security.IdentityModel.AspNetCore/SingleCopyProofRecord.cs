using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Remembers used DPoP proofs in memory, for an API that runs as one copy. Threads can share it.</summary>
/// <remarks>
/// <para>
/// Until the API restarts, a proof counts once, also when the date of the API's clock goes ahead or back. A step back of less
/// than 30 seconds changes nothing. When a proof that has left the memory can be recent again, the record cannot say whether
/// a proof is new, so <see cref="TryAddAsync"/> throws, however long that lasts. It ends when the date is late enough that
/// every proof that has left the memory is too old.
/// </para>
/// <para>
/// So when the API accepted proofs while its date was far ahead, and the date is then corrected, the API can answer 503 until
/// the date gets that far again, or until the API restarts. A proof is accepted at such a date only when its own time fits
/// that date, so this needs callers whose clocks were ahead too.
/// </para>
/// </remarks>
/// <param name="clock">The app's clock. It decides when a proof has been held long enough.</param>
internal sealed class SingleCopyProofRecord(TimeProvider clock) : IDPoPProofRecord
{
    /// <summary>
    /// How far the date may go back without effect. A proof is held for 180 seconds and is recent for at most 120
    /// (its <c>iat</c> may be 60 seconds ahead, and <see cref="ProofAge.s_limit"/> is 60), and of the 60 that are left,
    /// 30 are for this and 30 are for the time that a request takes between the age check and this record.
    /// </summary>
    private static readonly TimeSpan s_allowedStepBack = TimeSpan.FromSeconds(30);

    private readonly Lock _lock = new();
    private readonly HashSet<string> _proofs = new(StringComparer.Ordinal);

    /// <summary>The same proofs, with the one that leaves first in front, so dropping old ones never reads the others.</summary>
    private readonly PriorityQueue<string, DateTimeOffset> _byEnd = new();

    /// <summary>The latest end of all proofs that have left the memory. It never goes back.</summary>
    private DateTimeOffset _droppedEnd = DateTimeOffset.MinValue;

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
    /// <exception cref="InvalidOperationException">The date went back too far to say what is new.</exception>
    public ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct)
    {
        lock (_lock)
        {
            DateTimeOffset now = clock.GetUtcNow();
            while (_byEnd.TryPeek(out string? oldest, out DateTimeOffset end) && end <= now)
            {
                _byEnd.Dequeue();
                _proofs.Remove(oldest);

                // A proof that is held for a shorter time can leave later and still have an earlier end.
                _droppedEnd = end > _droppedEnd ? end : _droppedEnd;
            }

            if (now + s_allowedStepBack <= _droppedEnd)
            {
                // A proof first used at date d is recent up to and including d + 120 seconds. It leaves the memory only when
                // the date has reached its end, d + 180, and from then on the record answers only after d + 150. The proof is
                // then too old, whatever the date did in between.
                throw new InvalidOperationException("The date went back too far to say whether a proof is new.");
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
