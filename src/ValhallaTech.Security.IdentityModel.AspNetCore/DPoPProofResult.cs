namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>How the DPoP step of one request ended.</summary>
internal enum DPoPProofOutcome
{
    /// <summary>No decision. The step never gives this answer, and a caller treats it as <see cref="ProofRefused"/>.</summary>
    None = 0,

    /// <summary>The proof is good, belongs to the token, and was not used before.</summary>
    Accepted,

    /// <summary>
    /// The token names no key in the right form, or another key than the proof's. The answer is 401 with
    /// <c>invalid_token</c>.
    /// </summary>
    TokenRefused,

    /// <summary>
    /// There is not exactly one proof, or it is wrong, too old or used before. The answer is 401 with
    /// <c>invalid_dpop_proof</c>.
    /// </summary>
    ProofRefused,

    /// <summary>The record of used proofs failed or gave no answer in time. The answer is 503.</summary>
    RecordUnavailable,
}

/// <summary>The answer of <see cref="DPoPProofStep.CheckAsync"/> for one request.</summary>
/// <param name="Outcome">How the step ended.</param>
/// <param name="Error">
/// What was wrong, for the app's own log. It never holds text from the token or the proof. Null when the proof was accepted,
/// and never null otherwise.
/// </param>
internal sealed record DPoPProofResult(DPoPProofOutcome Outcome, string? Error);
