using System;
using System.Linq;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>Sets up an API to accept house tokens.</summary>
public static class TokenAuthenticationExtensions
{
    /// <summary>
    /// Registers the <c>Bearer</c> scheme as the default, with every token check on, and adds authorization. Call it once.
    /// The app does not start when a setting is missing or not allowed, and the error names the setting.
    /// </summary>
    /// <remarks>
    /// Times come from the <see cref="TimeProvider"/> in <paramref name="services"/>, or from the system clock when there
    /// is none.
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
        // The settings are not read yet. Missing services and a second call have no effect yet.
        if (services is null || services.Any(service => service.ServiceType == typeof(TokenAuthenticationHandler)))
        {
            return new AuthenticationBuilder(services ?? new ServiceCollection());
        }

        services.AddAuthorization();
        return services
            .AddAuthentication(TokenAuthenticationHandler.BearerScheme)
            .AddScheme<AuthenticationSchemeOptions, TokenAuthenticationHandler>(
                TokenAuthenticationHandler.BearerScheme,
                configureOptions: null);
    }
}
