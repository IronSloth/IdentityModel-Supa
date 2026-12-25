using System.Security.Claims;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>The answer of <see cref="TokenValidator.CheckAsync"/> for one token.</summary>
public sealed class TokenCheckResult
{
    /// <summary>Limits new results to this library.</summary>
    internal TokenCheckResult()
    {
    }

    /// <summary>Whether the token passed every check.</summary>
    public bool IsValid { get; internal init; }

    /// <summary>
    /// The token's claims, with their names as they are in the token. Null when the token was refused, and never null when
    /// it was accepted.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A user is identified by <c>iss</c> together with <c>sub</c>, never by <c>sub</c> alone, because two issuers can use
    /// the same <c>sub</c> for different users.
    /// </para>
    /// <para>
    /// <see cref="ClaimsIdentity.Name"/> reads the claim <see cref="ClaimTypes.Name"/>, and role checks read the claims
    /// <see cref="ClaimTypes.Role"/>. Both names are long addresses, so claims named <c>name</c>, <c>role</c> or
    /// <c>roles</c> are not read there.
    /// </para>
    /// </remarks>
    public ClaimsIdentity? Identity { get; internal init; }

    /// <summary>
    /// Why the token was refused, for the app's own log. It never holds a claim's value. Null when the token was accepted,
    /// and never null when it was refused.
    /// </summary>
    public string? Error { get; internal init; }

    /// <summary>
    /// Whether the last read of the issuer's keys failed. It can be true for an accepted token too, while keys that were
    /// read earlier still count.
    /// </summary>
    public bool IssuerUnavailable { get; internal init; }

    /// <summary>
    /// The trusted issuer whose rules checked the token, as the app's settings write it. Null when the check ended before it
    /// reached one. An encrypted token shows its issuer nowhere else.
    /// </summary>
    internal string? Issuer { get; init; }

    /// <summary>
    /// The number of the read that <see cref="IssuerUnavailable"/> is about. Checks that run at the same time can end in any
    /// order, and the result with the lower number is the older news about the issuer.
    /// </summary>
    internal long IssuerReadNumber { get; init; }

    /// <summary>Makes the result for a refused token.</summary>
    /// <param name="error">Why, without any claim's value.</param>
    internal static TokenCheckResult Refused(string error) => new() { Error = error };
}
