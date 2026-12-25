using System.Collections.Immutable;
using Microsoft.IdentityModel.JsonWebTokens;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Remembers the issuers whose keys could not be read, so that the app's log gets one warning for each outage and not one
/// for each request. Threads can share it.
/// </summary>
internal sealed class UnavailableIssuers
{
    private ImmutableHashSet<string> _issuers = [];

    /// <summary>Notes the result of one check.</summary>
    /// <param name="token">The token that was checked.</param>
    /// <param name="result">Its result.</param>
    /// <returns>Whether the token's issuer was available until now, and no longer is.</returns>
    internal bool HasNewOutage(string token, TokenCheckResult result)
    {
        if (result.IssuerUnavailable)
        {
            return ImmutableInterlocked.Update(ref _issuers, static (issuers, issuer) => issuers.Add(issuer), ReadIssuer(token));
        }

        // A refused token does not show that its issuer is back, because it may be refused before the keys are needed.
        if (result.IsValid && !_issuers.IsEmpty)
        {
            ImmutableInterlocked.Update(ref _issuers, static (issuers, issuer) => issuers.Remove(issuer), ReadIssuer(token));
        }

        return false;
    }

    /// <summary>Reads the issuer of a token whose form the validator has already checked.</summary>
    private static string ReadIssuer(string token) => new JsonWebToken(token).Issuer;
}
