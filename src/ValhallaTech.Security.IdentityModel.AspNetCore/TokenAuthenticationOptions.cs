namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// The settings of <see cref="TokenAuthenticationExtensions.AddHouseTokenAuthentication"/>. The issuer and the audience
/// are required, and everything else has a safe default.
/// </summary>
public sealed class TokenAuthenticationOptions : TokenValidatorOptions
{
}
