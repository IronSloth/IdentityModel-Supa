namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// The settings of <see cref="TokenAuthenticationExtensions.AddHouseTokenAuthentication"/>. The issuer and the audience
/// are required, and everything else has a safe default.
/// </summary>
public sealed class TokenAuthenticationOptions : TokenValidatorOptions
{
    /// <summary>
    /// Turns DPoP (RFC 9449) on. Every request then needs a token that names its caller's key, and a new proof made with
    /// that key. Null, the default, means off: the API accepts bearer tokens.
    /// </summary>
    public DPoPOptions? DPoP { get; set; }
}
