using System;
using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.Net.Http.Headers;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Signs a request in with the token in its <c>Authorization</c> header. The base class logs why a token was refused, at
/// level Information.
/// </summary>
/// <param name="options">The scheme's settings.</param>
/// <param name="logger">Makes the handler's log.</param>
/// <param name="encoder">Encodes text for addresses.</param>
internal sealed partial class TokenAuthenticationHandler(
    IOptionsMonitor<TokenSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder) : AuthenticationHandler<TokenSchemeOptions>(options, logger, encoder)
{
    /// <summary>The name of the scheme, in the app's services and in the <c>Authorization</c> header.</summary>
    internal const string BearerScheme = "Bearer";

    private static readonly long s_lastPossibleSecond = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    /// <inheritdoc/>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        StringValues headers = Request.Headers.Authorization;
        if (headers.Count > 1)
        {
            return AuthenticateResult.Fail("The request has more than one Authorization header.");
        }

        string[] schemeAndToken = headers.ToString().Split(' ', 2);
        if (!schemeAndToken[0].Equals(BearerScheme, StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        // RFC 6750 allows more than one space before the token.
        string token = schemeAndToken is [_, var rest] ? rest.TrimStart(' ') : string.Empty;
        TokenCheckResult result = await Options.Validator.CheckAsync(token, Context.RequestAborted).ConfigureAwait(false);
        if (Options.UnavailableIssuers.HasNewOutage(token, result))
        {
            LogUnreadableIssuerKeys(Logger);
        }

        return result is { IsValid: true, Identity: { } identity }
            ? AuthenticateResult.Success(MakeTicket(identity))
            : AuthenticateResult.Fail(result.Error!); // Never null for a refused token.
    }

    /// <inheritdoc/>
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        AuthenticateResult result = await HandleAuthenticateOnceSafeAsync().ConfigureAwait(false);
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.Append(HeaderNames.WWWAuthenticate, ChallengeWriter.WriteBearer(result.Failure is not null));
    }

    /// <summary>
    /// Makes a ticket that ends when the token does, so that ASP.NET Core can close a long connection then. An
    /// <c>exp</c> after the last possible time gives the last possible second.
    /// </summary>
    private AuthenticationTicket MakeTicket(ClaimsIdentity identity)
    {
        // Every accepted token has one exp. The check has rounded it to a whole number, so this always reads.
        string expires = identity.FindFirst(claim => claim.Type == JwtRegisteredClaimNames.Exp)!.Value;
        long seconds = Math.Min(long.Parse(expires, CultureInfo.InvariantCulture), s_lastPossibleSecond);
        var properties = new AuthenticationProperties { ExpiresUtc = DateTimeOffset.FromUnixTimeSeconds(seconds) };

        return new AuthenticationTicket(new ClaimsPrincipal(identity), properties, Scheme.Name);
    }

    [LoggerMessage(
        EventId = 1,
        EventName = "IssuerKeysUnreadable",
        Level = LogLevel.Warning,
        Message = "The keys of a trusted issuer could not be read. Its tokens are refused while no earlier keys count.")]
    private static partial void LogUnreadableIssuerKeys(ILogger logger);
}
