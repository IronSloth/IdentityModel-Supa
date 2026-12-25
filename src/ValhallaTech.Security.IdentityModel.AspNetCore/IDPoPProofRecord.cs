using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// The record of used DPoP proofs that all copies of an API share, for example in a Valkey server. Many requests use one
/// object at the same time, so it must allow that.
/// </summary>
public interface IDPoPProofRecord
{
    /// <summary>
    /// Adds a proof if the record does not hold it yet. Looking and adding must be one atomic step for all copies of the API.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The method must be asynchronous all the way. It must never block its thread, for example with <c>Task.Wait</c> or
    /// <c>Task.Result</c>, and it must pass <paramref name="ct"/> on to everything that it calls.
    /// </para>
    /// <para>
    /// Throw when the record cannot be reached. The API then answers 503, as it does when there is no answer within 2 seconds.
    /// The API's log then has only the type of the exception, so write anything else that you need to a log of your own.
    /// </para>
    /// </remarks>
    /// <param name="proofId">
    /// Stands for one proof. It is a SHA-256 value as 43 base64url characters. Compare it exactly, letter case included.
    /// </param>
    /// <param name="keepFor">
    /// How long the record must hold the proof, counted from now. Use a store that never drops an entry earlier.
    /// </param>
    /// <param name="ct">Canceled when nobody waits for the answer any longer.</param>
    /// <returns>True when this call added the proof, and false when the record already held it.</returns>
    ValueTask<bool> TryAddAsync(string proofId, TimeSpan keepFor, CancellationToken ct);
}
