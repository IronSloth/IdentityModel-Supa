using System;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Turns on the extended password rules for ASP.NET Core Identity.
/// </summary>
public static class ExtendedPasswordExtensions
{
    /// <summary>
    /// Turns on the extended password rules, the check itself, and the <c>newpassword</c> form tag's use of the rules.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The app does not start when a setting is invalid. It then fails with an <see cref="OptionsValidationException"/>
    /// that names the setting. To replace the messages, see <see cref="ExtendedIdentityErrorDescriber"/>.
    /// </para>
    /// <para>
    /// Password settings that the app changes after this call apply too, and the same startup check covers them. If the
    /// app later replaces <see cref="IdentityOptions.Password"/> with an object that is not
    /// <see cref="ExtendedPasswordOptions"/>, the app does not start, because the extended rules would be lost.
    /// </para>
    /// <para>
    /// A second call starts from the settings of the first, and does not add the check again.
    /// </para>
    /// </remarks>
    /// <param name="builder">The app's Identity setup. Cannot be null.</param>
    /// <param name="configure">
    /// Sets the password rules, starting from the app's existing password settings. Cannot be null.
    /// </param>
    /// <returns>The same <paramref name="builder"/>, so that calls can be chained. Never null.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public static IdentityBuilder AddExtendedPasswordRules(
        this IdentityBuilder builder,
        Action<ExtendedPasswordOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);

        builder.Services
            .AddOptionsWithValidateOnStart<IdentityOptions, ExtendedPasswordStartupCheck>()
            .Configure(options =>
            {
                ExtendedPasswordOptions password = options.Password as ExtendedPasswordOptions ?? Copy(options.Password);
                configure(password);
                options.Password = password;
            });

        builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped(
            typeof(IPasswordValidator<>).MakeGenericType(builder.UserType),
            typeof(ExtendedPasswordValidator<>).MakeGenericType(builder.UserType)));

        return builder;
    }

    private static ExtendedPasswordOptions Copy(PasswordOptions source) => new()
    {
        RequiredLength = source.RequiredLength,
        RequiredUniqueChars = source.RequiredUniqueChars,
        RequireNonAlphanumeric = source.RequireNonAlphanumeric,
        RequireLowercase = source.RequireLowercase,
        RequireUppercase = source.RequireUppercase,
        RequireDigit = source.RequireDigit,
    };
}
