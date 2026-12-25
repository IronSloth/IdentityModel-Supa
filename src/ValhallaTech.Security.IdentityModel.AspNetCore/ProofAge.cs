using System;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Decides whether a DPoP proof is recent enough.</summary>
internal static class ProofAge
{
    /// <summary>The oldest that a proof may be.</summary>
    internal static readonly TimeSpan s_limit = TimeSpan.FromSeconds(60);

    /// <summary>
    /// A proof is recent until it is older than <see cref="s_limit"/>, to the fraction of a second. A proof from the future
    /// is recent too, because the DPoP package limits those.
    /// </summary>
    /// <param name="issuedAt">The proof's <c>iat</c>.</param>
    /// <param name="now">The time on the app's clock.</param>
    /// <returns>Whether the proof is recent.</returns>
    internal static bool IsRecent(DateTimeOffset issuedAt, DateTimeOffset now) => now - issuedAt <= s_limit;
}
