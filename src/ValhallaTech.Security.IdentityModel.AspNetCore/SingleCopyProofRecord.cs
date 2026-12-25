using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Remembers used DPoP proofs in memory, for an API that runs as one copy. Threads can share it.</summary>
/// <remarks>
/// The date of the clock decides, so a proof counts once as long as the clocks of the API and the caller are right when the
/// proof is made and whenever it comes. The API's date may go ahead and come back in between. A step back of less than 30
/// seconds changes nothing. When a proof that has left the memory can be recent again, the record cannot say whether a
/// proof is new, so <see cref="TryAddAsync"/> throws. That ends when such a proof is too old, and it never lasts longer than
/// the time that a proof is held.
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

    /// <summary>The latest end of a proof that has left the memory, or less after the date went far back.</summary>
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

                // Proofs leave in the order of their ends, so this is the latest end so far.
                _droppedEnd = end;
            }

            if (now + s_allowedStepBack <= _droppedEnd)
            {
                // A proof first used at date d is recent up to and including d + 120 seconds, and its end is d + 180.
                // The record answers again after d + 150, or more than 150 seconds after the first call that came here.
                // When the date went ahead and is right again, that call has the date d or later, and the proof is then
                // too old. This needs clocks that are right when the proof is made and when it comes back.
                DateTimeOffset latest = now + keepFor;
                _droppedEnd = latest < _droppedEnd ? latest : _droppedEnd;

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
