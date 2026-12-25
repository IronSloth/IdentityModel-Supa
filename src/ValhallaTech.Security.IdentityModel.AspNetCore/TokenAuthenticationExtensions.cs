using System;
using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Sets up an API to accept house tokens.</summary>
public static class TokenAuthenticationExtensions
{
    /// <summary>
    /// Registers the <c>Bearer</c> scheme, with every token check on, and adds authorization. Call it once. The app does not
    /// start when a setting is missing or not allowed, and the error names the setting.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>Bearer</c> is the default scheme, unless the app chooses another one. <c>AddIdentity</c> chooses its cookie
    /// scheme, whether it is called before or after this method. In such an app, name the scheme on each API endpoint, for
    /// example with <c>[Authorize(AuthenticationSchemes = "Bearer")]</c>.
    /// </para>
    /// <para>
    /// With <see cref="TokenAuthenticationOptions.DPoP"/> set, a request must use the <c>DPoP</c> scheme in its
    /// <c>Authorization</c> header. The name of the scheme in the app stays <c>Bearer</c>. A proof names the address that the
    /// caller used, and the host in it must be one of the API's own names. So the app must set <c>AllowedHosts</c> to those
    /// names, as the remarks on <see cref="DPoPOptions"/> say.
    /// </para>
    /// <para>
    /// With DPoP behind a proxy, the app must set up ASP.NET Core's forwarded headers, so that the request has the scheme, the
    /// host and the path prefix that the caller used. Call <c>UseForwardedHeaders()</c>, then <c>UseAuthentication()</c> and
    /// <c>UseAuthorization()</c>, in this order. With only the first call, <c>WebApplication</c> runs authentication before it.
    /// </para>
    /// <para>
    /// The signed-in user has the token's claims, with their names as they are in the token. <c>Identity.Name</c> reads the
    /// claim <see cref="ClaimTypes.Name"/>, and <c>[Authorize(Roles = "…")]</c> reads the claims
    /// <see cref="ClaimTypes.Role"/>. Both names are long addresses, so claims named <c>name</c>, <c>role</c> or
    /// <c>roles</c> are not read there. Use a policy with <c>RequireClaim("role", "…")</c> for those.
    /// </para>
    /// <para>
    /// The sign-in ends at the token's <c>exp</c>. That is when ASP.NET Core can close an open connection. A new request is
    /// accepted for up to 60 seconds after <c>exp</c>, to allow for clock differences. Times come from the
    /// <see cref="TimeProvider"/> in <paramref name="services"/>, or from the system clock when there is none.
    /// </para>
    /// </remarks>
    /// <param name="services">The app's services. Must not be null.</param>
    /// <param name="configure">Sets the issuer, the audience and any other setting. Must not be null.</param>
    /// <returns>The builder, for adding other schemes. Never null.</returns>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="services"/> or <paramref name="configure"/> is null.
    /// </exception>
    /// <exception cref="InvalidOperationException">It was already called for these services.</exception>
    public static AuthenticationBuilder AddHouseTokenAuthentication(
        this IServiceCollection services,
        Action<TokenAuthenticationOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (services.Any(service => service.ServiceType == typeof(TokenAuthenticationHandler)))
        {
            throw new InvalidOperationException($"{nameof(AddHouseTokenAuthentication)} was already called. Call it once.");
        }

        // The validator is built before the app starts to listen, so a wrong setting stops the start.
        services.AddOptions<TokenSchemeOptions>(TokenAuthenticationHandler.BearerScheme)
            .Configure<IServiceProvider>((scheme, provider) =>
            {
                var settings = new TokenAuthenticationOptions();
                configure(settings);
                TimeProvider clock = provider.GetService<TimeProvider>() ?? TimeProvider.System;
                scheme.Validator = new TokenValidator(settings, clock);
                scheme.ProofStep = settings.DPoP is { } dpop
                    ? new DPoPProofStep(dpop, settings.AllowES512, provider, clock)
                    : null;
            })
            .ValidateOnStart();

        services.AddAuthorization();
        return services
            .AddAuthentication(TokenAuthenticationHandler.BearerScheme)
            .AddScheme<TokenSchemeOptions, TokenAuthenticationHandler>(
                TokenAuthenticationHandler.BearerScheme,
                configureOptions: null);
    }
}
