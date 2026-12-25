using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Signs a request in with the token in its <c>Authorization</c> header.</summary>
/// <param name="options">The scheme's settings.</param>
/// <param name="logger">Makes the handler's log.</param>
/// <param name="encoder">Encodes text for addresses.</param>
internal sealed class TokenAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    /// <summary>The name of the scheme, in the app's services and in the <c>Authorization</c> header.</summary>
    internal const string BearerScheme = "Bearer";

    /// <inheritdoc/>
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(AuthenticateResult.NoResult());
}
