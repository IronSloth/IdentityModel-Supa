using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>One issuer that the app trusts, with its own keys, algorithms and token types.</summary>
internal sealed class TrustedIssuer
{
    /// <summary>The types that count when the app names none.</summary>
    private static readonly string[] s_accessTokenTypes = ["at+jwt", "application/at+jwt"];

    private static readonly JsonWebTokenHandler s_handler = new() { MapInboundClaims = false };

    private readonly string _issuer;
    private readonly string _audience;
    private readonly string[] _tokenTypes;
    private readonly TimeProvider _clock;
    private readonly IssuerKeySource _keys;

    /// <summary>Keeps the settings of one issuer.</summary>
    /// <param name="issuer">The issuer, exactly as its tokens write it.</param>
    /// <param name="audience">The app's own name in <c>aud</c>.</param>
    /// <param name="tokenType">The exact type of the issuer's tokens, or null for access tokens.</param>
    /// <param name="readKeys">
    /// Gives the issuer's keys by key ID, or null when they cannot be read. It is called again for keys that the app gave
    /// too, and gives the same ones each time, so those never expire.
    /// </param>
    /// <param name="clock">The app's clock.</param>
    internal TrustedIssuer(
        string issuer,
        string audience,
        string? tokenType,
        Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> readKeys,
        TimeProvider clock)
    {
        _issuer = issuer;
        _audience = audience;
        _tokenTypes = tokenType is null ? s_accessTokenTypes : [tokenType];
        _clock = clock;
        _keys = new IssuerKeySource(readKeys, MakeParameters, clock);
    }

    /// <summary>Checks a token that names this issuer.</summary>
    internal async Task<TokenCheckResult> CheckAsync(JsonWebToken token, CancellationToken ct)
    {
        // A JSON null gives null here. It counts as missing, and no key has an empty ID.
        IssuerKeyLookup lookup = await _keys.FindAsync(token.Kid ?? string.Empty, ct).ConfigureAwait(false);
        ClaimsIdentity? identity = null;
        string? error;
        if (lookup.Key is not { } key)
        {
            error = lookup.HasLastReadFailed
                ? "The keys of the token's issuer could not be read."
                : "The token's kid names no key of its issuer.";
        }
        else if (token.Alg != key.Algorithm)
        {
            error = "The token's alg is not the algorithm of its key.";
        }
        else
        {
            TokenValidationResult result = await s_handler.ValidateTokenAsync(token, key.Parameters).ConfigureAwait(false);
            error = result.IsValid ? ReadIdentity(result, out identity) : Describe(result.Exception);
        }

        return new TokenCheckResult
        {
            IsValid = error is null,
            Identity = identity,
            Error = error,
            Issuer = _issuer,
            IssuerUnavailable = lookup.HasLastReadFailed,
            IssuerReadNumber = lookup.ReadNumber,
        };
    }

    /// <summary>Reads the identity of a token that passed every check.</summary>
    /// <returns>Why the claims cannot be read, or null when they can.</returns>
    private static string? ReadIdentity(TokenValidationResult result, out ClaimsIdentity? identity)
    {
        try
        {
            identity = result.ClaimsIdentity;
            return null;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            // The claims are read here for the first time. An actor claim that is no token itself ends here.
            identity = null;
            return "The token's claims cannot be read.";
        }
    }

    /// <summary>Says what was wrong in the library's own words, because the message of the error can hold claims.</summary>
    private static string Describe(Exception error) => error switch
    {
        SecurityTokenInvalidSignatureException => "The token's signature is wrong.",
        SecurityTokenInvalidLifetimeException => "The token has no exp, or its times do not allow its use now.",
        SecurityTokenInvalidAudienceException => "The token is for another audience.",
        SecurityTokenInvalidTypeException => "The token's typ does not count for its issuer.",
        _ => "The token is not valid.",
    };

    private TokenValidationParameters MakeParameters(IssuerKey key) => new()
    {
        IssuerSigningKey = key.Key,
        TryAllIssuerSigningKeys = false,
        ValidAlgorithms = [key.Algorithm],
        ValidIssuer = _issuer,
        ValidAudience = _audience,
        IgnoreTrailingSlashWhenValidatingAudience = false,
        ValidTypes = _tokenTypes,
        LifetimeValidator = (notBefore, expires, _, _) => LifetimeRule.IsCurrent(notBefore, expires, _clock.GetUtcNow()),
    };
}
