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
}
