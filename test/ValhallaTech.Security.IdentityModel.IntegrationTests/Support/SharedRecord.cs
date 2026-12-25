using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.AspNetCore;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// A record of used proofs that several copies of an API can share. It adds in one atomic step, and forgets a proof as soon
/// as its time is over.
/// </summary>
/// <param name="clock">The clock that decides when a proof's time is over.</param>
internal sealed class SharedRecord(TimeProvider clock) : IDPoPProofRecord
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, DateTimeOffset> _heldUntil = [];

    /// <summary>Answers in place of the record while it is not null.</summary>
    public Func<CancellationToken, ValueTask<bool>>? Failure { get; set; }

    /// <inheritdoc/>
    public ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct)
    {
        if (Failure is { } failure)
        {
            return failure(ct);
        }

        lock (_lock)
        {
            DateTimeOffset now = clock.GetUtcNow();
            if (_heldUntil.TryGetValue(proofId, out DateTimeOffset end) && now < end)
            {
                return ValueTask.FromResult(false);
            }

            _heldUntil[proofId] = now + keepFor;

            return ValueTask.FromResult(true);
        }
    }
}
