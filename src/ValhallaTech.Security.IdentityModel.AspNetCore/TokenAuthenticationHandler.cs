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

    /// <summary>The name of the scheme in the <c>Authorization</c> header when DPoP is on.</summary>
    internal const string DPoPScheme = "DPoP";

    private static readonly long s_lastPossibleSecond = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    /// <summary>How the check of this request's DPoP proof ended, or null when there was none.</summary>
    private DPoPProofOutcome? _proofOutcome;

    /// <inheritdoc/>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        StringValues headers = Request.Headers.Authorization;
        if (headers.Count > 1)
        {
            return AuthenticateResult.Fail("The request has more than one Authorization header.");
        }

        string[] schemeAndToken = headers.ToString().Split(' ', 2);
        string scheme = Options.ProofStep is null ? BearerScheme : DPoPScheme;
        if (!schemeAndToken[0].Equals(scheme, StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        // RFC 6750 allows more than one space before the token.
        string token = schemeAndToken is [_, var rest] ? rest.TrimStart(' ') : string.Empty;
        TokenCheckResult result = await Options.Validator.CheckAsync(token, Context.RequestAborted).ConfigureAwait(false);
        if (Options.UnavailableIssuers.HasNewOutage(token, result))
        {
            LogUnreadableIssuerKeys(Logger, result.Issuer!); // Never null when the issuer's keys were needed.
        }

        if (result is not { IsValid: true, Identity: { } identity })
        {
            return AuthenticateResult.Fail(result.Error!); // Never null for a refused token.
        }

        return Options.ProofStep is { } step && await FindProofErrorAsync(step, token, identity).ConfigureAwait(false) is { } error
            ? AuthenticateResult.Fail(error)
            : AuthenticateResult.Success(MakeTicket(identity));
    }

    /// <inheritdoc/>
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        AuthenticateResult result = await HandleAuthenticateOnceSafeAsync().ConfigureAwait(false);
        if (_proofOutcome is DPoPProofOutcome.RecordUnavailable)
        {
            // Nothing is wrong with the token or the proof, so there is no challenge.
            Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        bool isRefused = result.Failure is not null;
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.Append(
            HeaderNames.WWWAuthenticate,
            Options.ProofStep is { } step
                ? ChallengeWriter.WriteDPoP(isRefused, _proofOutcome, step.Algorithms)
                : ChallengeWriter.WriteBearer(isRefused));
    }

    /// <summary>Checks the DPoP proof of a request whose token was accepted. Null means that it is good.</summary>
    private async Task<string?> FindProofErrorAsync(DPoPProofStep step, string token, ClaimsIdentity identity)
    {
        DPoPProofResult result = await step.CheckAsync(Request, token, identity, Context.RequestAborted).ConfigureAwait(false);
        _proofOutcome = result.Outcome;
        if (result.Outcome is DPoPProofOutcome.RecordUnavailable)
        {
            LogUnavailableProofRecord(Logger, result.Error!); // Never null for a proof that was not accepted.
        }

        return result.Outcome is DPoPProofOutcome.Accepted ? null : result.Error!;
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
        Message = "The keys of the trusted issuer {Issuer} could not be read. "
            + "Its tokens are refused while no earlier keys count.")]
    private static partial void LogUnreadableIssuerKeys(ILogger logger, string issuer);

    [LoggerMessage(
        EventId = 2,
        EventName = "ProofRecordUnavailable",
        Level = LogLevel.Error,
        Message = "A request was not signed in, because its DPoP proof could not be recorded. {Reason}")]
    private static partial void LogUnavailableProofRecord(ILogger logger, string reason);
}
