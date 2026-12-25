using System;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>Decides whether a token's times allow its use now.</summary>
internal static class LifetimeRule
{
    /// <summary>The largest difference allowed between the issuer's clock and the app's clock.</summary>
    internal static readonly TimeSpan s_allowedClockDifference = TimeSpan.FromSeconds(60);

    /// <summary>
    /// A token is current from <paramref name="notBefore"/> until <paramref name="expires"/>, with
    /// <see cref="s_allowedClockDifference"/> on both sides.
    /// </summary>
    /// <param name="notBefore">The token's <c>nbf</c> in UTC, or null when it has none.</param>
    /// <param name="expires">The token's <c>exp</c> in UTC, or null when it has none. Such a token is never current.</param>
    /// <param name="now">The time on the app's clock.</param>
    /// <returns>
    /// Whether the token is current. Never true when <paramref name="notBefore"/> is later than <paramref name="expires"/>.
    /// </returns>
    internal static bool IsCurrent(DateTime? notBefore, DateTime? expires, DateTimeOffset now)
    {
        if (expires is not DateTime end || notBefore > end)
        {
            return false;
        }

        // Only differences are compared, because a sum could pass the first or the last possible time.
        return now.UtcDateTime - end < s_allowedClockDifference
            && (notBefore is not DateTime start || start - now.UtcDateTime <= s_allowedClockDifference);
    }
}
