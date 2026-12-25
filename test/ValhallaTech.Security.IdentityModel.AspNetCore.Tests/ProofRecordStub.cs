using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>A record of used proofs that keeps every call, and answers what the test says. Use it from one thread.</summary>
internal sealed class ProofRecordStub : IDPoPProofRecord
{
    /// <summary>The calls so far.</summary>
    internal List<(string ProofId, TimeSpan KeepFor)> Calls { get; } = [];

    /// <summary>Gives the answer of the next calls. By default, every proof is new.</summary>
    internal Func<CancellationToken, ValueTask<bool>> Answer { get; set; } = _ => ValueTask.FromResult(true);

    /// <inheritdoc/>
    public ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct)
    {
        Calls.Add((proofId, keepFor));

        return Answer(ct);
    }
}
