using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>A public key that checks the tokens of one issuer.</summary>
/// <param name="KeyId">The key's ID. Never empty.</param>
/// <param name="Algorithm">The one algorithm that the key counts for.</param>
/// <param name="Key">The key itself, without a private part.</param>
internal sealed record IssuerKey(string KeyId, string Algorithm, SecurityKey Key);
