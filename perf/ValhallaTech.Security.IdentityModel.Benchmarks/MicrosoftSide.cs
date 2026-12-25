using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Uses Microsoft.IdentityModel alone, with the settings that the library gives it. One handler serves every token, as its
/// own guidance says.
/// </summary>
internal static class MicrosoftSide
{
    /// <summary>The library adds no <c>nbf</c>, so this handler adds none either.</summary>
    private static readonly JsonWebTokenHandler s_handler = new()
    {
        MapInboundClaims = false,
        SetDefaultTimesOnTokenCreation = false,
    };

    /// <summary>
    /// Whether this side can open a token with the library's encryption. It uses Windows' own BCrypt.dll for
    /// <c>A256GCM</c>, so it cannot do that on another system. <see cref="EncryptionPair.ProveAsync"/> fails on the day that
    /// it can.
    /// </summary>
    internal static bool OpensEncryptedTokens => OperatingSystem.IsWindows();

    /// <summary>Makes the good token.</summary>
    /// <param name="credentials">The key that signs, and its algorithm.</param>
    /// <param name="lifetime">How long the token is valid.</param>
    internal static string Make(SigningCredentials credentials, TimeSpan lifetime)
    {
        DateTime now = DateTime.UtcNow;

        return Make(new SecurityTokenDescriptor
        {
            Issuer = GoodToken.Issuer,
            Audience = GoodToken.Audience,
            TokenType = GoodToken.TokenType,
            IssuedAt = now,
            Expires = now + lifetime,
            Claims = new Dictionary<string, object> { [JwtRegisteredClaimNames.Sub] = GoodToken.Subject },
            SigningCredentials = credentials,
        });
    }

    /// <summary>Makes any signed token, such as a DPoP proof.</summary>
    /// <param name="token">What the token says, and the key that signs.</param>
    internal static string Make(SecurityTokenDescriptor token) => s_handler.CreateToken(token);

    /// <summary>Makes the settings of a check, which an app keeps.</summary>
    /// <param name="issuerKey">The public key of the issuer.</param>
    /// <param name="algorithm">The algorithm of the issuer.</param>
    /// <param name="decryptionKey">The API's decryption key, or null when it takes signed tokens only.</param>
    internal static TokenValidationParameters NewParameters(
        JsonWebKey issuerKey,
        string algorithm,
        SecurityKey? decryptionKey = null)
    {
        var published = new JsonWebKeySet { Keys = { issuerKey } };

        return new TokenValidationParameters
        {
            // An app gets the keys of an issuer in this form from the issuer's metadata.
            IssuerSigningKey = published.GetSigningKeys().Single(),
            TokenDecryptionKey = decryptionKey,
            TryAllIssuerSigningKeys = false,
            ValidAlgorithms = decryptionKey is null ? [algorithm] : [algorithm, SecurityAlgorithms.Aes256Gcm],
            ValidIssuer = GoodToken.Issuer,
            ValidAudience = GoodToken.Audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidTypes = [GoodToken.TokenType, $"application/{GoodToken.TokenType}"],
            ClockSkew = TimeSpan.FromSeconds(60),
        };
    }

    /// <summary>Checks a token and gives its identity.</summary>
    /// <param name="parameters">The settings.</param>
    /// <param name="token">The token.</param>
    /// <exception cref="InvalidOperationException">The token was refused.</exception>
    internal static async Task<ClaimsIdentity> CheckAsync(TokenValidationParameters parameters, string token)
    {
        TokenValidationResult result = await s_handler.ValidateTokenAsync(token, parameters).ConfigureAwait(false);

        return result.IsValid
            ? result.ClaimsIdentity
            : throw new InvalidOperationException("Microsoft.IdentityModel refused a token.", result.Exception);
    }
}
