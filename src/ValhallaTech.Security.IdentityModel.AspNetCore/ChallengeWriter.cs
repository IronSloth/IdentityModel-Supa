namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Writes the value of the <c>WWW-Authenticate</c> header of a 401 answer.</summary>
internal static class ChallengeWriter
{
    /// <summary>
    /// Writes the challenge of the <c>Bearer</c> scheme. It is the same for every refused token, whatever the reason.
    /// </summary>
    /// <param name="isTokenRefused">
    /// True when the request had a token that was refused, and false when it had no token.
    /// </param>
    /// <returns>The scheme, with <c>error="invalid_token"</c> when a token was refused.</returns>
    internal static string WriteBearer(bool isTokenRefused) =>
        isTokenRefused ? "Bearer error=\"invalid_token\"" : "Bearer";

    /// <summary>
    /// Writes the challenge of the <c>DPoP</c> scheme. It says whether the token or the proof was refused, and nothing else
    /// about the reason.
    /// </summary>
    /// <param name="isRefused">True when the request was refused, and false when it had no token.</param>
    /// <param name="proofOutcome">How the check of the proof ended, or null when the token was refused before it.</param>
    /// <param name="algorithms">The algorithms that a proof may use, with a space between them.</param>
    /// <returns>The scheme and its algorithms, with an error when the request was refused.</returns>
    internal static string WriteDPoP(bool isRefused, DPoPProofOutcome? proofOutcome, string algorithms)
    {
        if (!isRefused)
        {
            return $"DPoP algs=\"{algorithms}\"";
        }

        string error = proofOutcome is null or DPoPProofOutcome.TokenRefused ? "invalid_token" : "invalid_dpop_proof";
        return $"DPoP error=\"{error}\", algs=\"{algorithms}\"";
    }
}
