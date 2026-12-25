using System;
using System.Collections.Generic;
using System.Linq;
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

    /// <summary>The settings for each key by key ID, or null when the read failed. The first token starts the read.</summary>
    private readonly Lazy<Task<Dictionary<string, KeySettings>?>> _keys;

    /// <summary>Keeps the settings of one issuer.</summary>
    /// <param name="issuer">The issuer, exactly as its tokens write it.</param>
    /// <param name="audience">The app's own name in <c>aud</c>.</param>
    /// <param name="tokenType">The exact type of the issuer's tokens, or null for access tokens.</param>
    /// <param name="readKeys">Gives the issuer's keys by key ID, or null when they cannot be read.</param>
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
        _keys = new(() => ReadSettingsAsync(readKeys));
    }

    /// <summary>Checks a token that names this issuer.</summary>
    internal async Task<TokenCheckResult> CheckAsync(JsonWebToken token, CancellationToken ct)
    {
        Dictionary<string, KeySettings>? keys = await _keys.Value.WaitAsync(ct).ConfigureAwait(false);
        if (keys is null)
        {
            return new TokenCheckResult { Error = "The keys of the token's issuer could not be read.", IssuerUnavailable = true };
        }

        // A JSON null gives null here. It counts as missing, and no key has an empty ID.
        if (!keys.TryGetValue(token.Kid ?? string.Empty, out KeySettings? key))
        {
            return TokenCheckResult.Refused("The token's kid names no key of its issuer.");
        }

        if (token.Alg != key.Algorithm)
        {
            return TokenCheckResult.Refused("The token's alg is not the algorithm of its key.");
        }

        TokenValidationResult result = await s_handler.ValidateTokenAsync(token, key.Parameters).ConfigureAwait(false);
        return result.IsValid ? Accept(result) : TokenCheckResult.Refused(Describe(result.Exception));
    }

    private static TokenCheckResult Accept(TokenValidationResult result)
    {
        try
        {
            return new TokenCheckResult { IsValid = true, Identity = result.ClaimsIdentity };
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            // The claims are read here for the first time. An actor claim that is no token itself ends here.
            return TokenCheckResult.Refused("The token's claims cannot be read.");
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

    private async Task<Dictionary<string, KeySettings>?> ReadSettingsAsync(
        Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> readKeys)
    {
        IReadOnlyDictionary<string, IssuerKey>? keys = await readKeys().ConfigureAwait(false);
        return keys?.Values.ToDictionary(
            key => key.KeyId,
            key => new KeySettings(key.Algorithm, MakeParameters(key)),
            StringComparer.Ordinal);
    }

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

    /// <summary>The one algorithm of a key, and the fixed settings that check a token with that key only.</summary>
    private sealed record KeySettings(string Algorithm, TokenValidationParameters Parameters);
}
