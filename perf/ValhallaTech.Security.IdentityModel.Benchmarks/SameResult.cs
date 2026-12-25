using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>Shows that both sides give the same result. Nothing here is timed.</summary>
internal static class SameResult
{
    /// <summary>
    /// Throws unless two signed tokens have the same header, the same lifetime and the same claims. Only their times may
    /// differ.
    /// </summary>
    /// <param name="first">A signed token.</param>
    /// <param name="second">Another signed token.</param>
    /// <exception cref="InvalidOperationException">The tokens say different things.</exception>
    internal static void OfMaking(string first, string second) => ShouldBeSame(Describe(first), Describe(second));

    /// <summary>
    /// Throws unless both sides accept a token with the same claims, and refuse it when its last part was changed.
    /// </summary>
    /// <param name="validator">The library's validator.</param>
    /// <param name="parameters">The settings of Microsoft.IdentityModel.</param>
    /// <param name="token">The token, signed or encrypted.</param>
    /// <exception cref="InvalidOperationException">
    /// A side refused the token or accepted the changed one, or the sides read different claims.
    /// </exception>
    internal static async Task OfCheckingAsync(TokenValidator validator, TokenValidationParameters parameters, string token)
    {
        ClaimsIdentity library = await LibrarySide.CheckAsync(validator, token).ConfigureAwait(false);
        ClaimsIdentity microsoft = await MicrosoftSide.CheckAsync(parameters, token).ConfigureAwait(false);
        ShouldBeSame(Describe(library), Describe(microsoft));

        string changed = ChangeLastPart(token);
        await ShouldRefuseAsync(() => LibrarySide.CheckAsync(validator, changed)).ConfigureAwait(false);
        await ShouldRefuseAsync(() => MicrosoftSide.CheckAsync(parameters, changed)).ConfigureAwait(false);
    }

    /// <summary>Throws unless a check refuses.</summary>
    /// <param name="check">The check. It throws <see cref="InvalidOperationException"/> when it refuses.</param>
    /// <exception cref="InvalidOperationException">The check accepted.</exception>
    internal static async Task ShouldRefuseAsync(Func<Task> check)
    {
        try
        {
            await check().ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            return;
        }

        throw new InvalidOperationException("A check accepted what it has to refuse.");
    }

    private static void ShouldBeSame(string first, string second)
    {
        if (first != second)
        {
            throw new InvalidOperationException($"The sides give different results: '{first}' and '{second}'.");
        }
    }

    /// <summary>Changes one character of the signature, or of the tag of an encrypted token.</summary>
    private static string ChangeLastPart(string token)
    {
        int place = token.LastIndexOf('.') + 5;

        return $"{token[..place]}{(token[place] == 'A' ? 'B' : 'A')}{token[(place + 1)..]}";
    }

    private static string Describe(string token)
    {
        var jwt = new JsonWebToken(token);
        IEnumerable<string> claims = jwt.Claims
            .Where(claim => claim.Type is not (JwtRegisteredClaimNames.Iat or JwtRegisteredClaimNames.Exp))
            .Select(claim => $"{claim.Type}={claim.Value}");

        return Join([$"alg={jwt.Alg}", $"kid={jwt.Kid}", $"typ={jwt.Typ}", $"lifetime={jwt.ValidTo - jwt.IssuedAt}", .. claims]);
    }

    private static string Describe(ClaimsIdentity identity) =>
        Join(identity.Claims.Select(claim => $"{claim.Type}={claim.Value}"));

    private static string Join(IEnumerable<string> parts) => string.Join(' ', parts.Order(StringComparer.Ordinal));
}
