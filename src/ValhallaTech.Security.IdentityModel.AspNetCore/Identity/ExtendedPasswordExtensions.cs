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
    /// <see cref="ExtendedPasswordOptions"/>, the app does not start, because the extended rules would be lost. When only
    /// the <c>UserManager</c> holds such an object, each password check throws an <see cref="OptionsValidationException"/>.
    /// </para>
    /// <para>
    /// If the app already uses its own class for the password settings, derive it from
    /// <see cref="ExtendedPasswordOptions"/>. The app does not start with any other class derived from
    /// <see cref="PasswordOptions"/>.
    /// </para>
    /// <para>
    /// The settings and the check are for every user type of the app. A second call starts from the settings of the
    /// first, and does not add the check again. So a later call for another user type changes the settings for all.
    /// To give one user type neither of the two limits, set <c>Options</c> of its <c>UserManager</c> to an
    /// <see cref="IdentityOptions"/> object of its own. That object starts from the defaults of ASP.NET Core, so copy every
    /// other setting of the app into it, such as <see cref="PasswordOptions.RequiredLength"/> and
    /// <see cref="IdentityOptions.Lockout"/>. The password settings in it must be an <see cref="ExtendedPasswordOptions"/>
    /// object, with <see cref="ExtendedPasswordOptions.MaxLength"/> and
    /// <see cref="ExtendedPasswordOptions.MaxConsecutiveChars"/> left null.
    /// </para>
    /// <para>
    /// Do not also add <see cref="ExtendedPasswordValidator{TUser}"/>, before or after this call, because each error
    /// would then appear twice.
    /// </para>
    /// <para>
    /// Set <see cref="ExtendedPasswordOptions.MaxLength"/> and
    /// <see cref="ExtendedPasswordOptions.MaxConsecutiveChars"/> only in this call. Do not rely on a configuration
    /// section that is bound to <see cref="IdentityOptions"/> for these two, before or after this call. No error appears
    /// when they are not set. To take a limit from configuration, read the value inside <paramref name="configure"/>:
    /// </para>
    /// <code><![CDATA[
    /// builder.AddExtendedPasswordRules(options =>
    /// {
    ///     options.MaxLength = configuration.GetValue<int?>("PasswordLimits:MaxLength");
    ///     options.MaxConsecutiveChars = configuration.GetValue<int?>("PasswordLimits:MaxConsecutiveChars");
    /// });
    /// ]]></code>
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

        // The settings are for the whole app, so the check is for every user type.
        builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped(
            typeof(IPasswordValidator<>),
            typeof(RequiredExtendedPasswordValidator<>)));

        return builder;
    }

    private static ExtendedPasswordOptions Copy(PasswordOptions source)
    {
        // A derived class may have settings of its own, which a copy would lose.
        if (source.GetType() != typeof(PasswordOptions))
        {
            throw new OptionsValidationException(
                Options.DefaultName,
                typeof(IdentityOptions),
                [
                    $"IdentityOptions.Password is a {source.GetType()}, which AddExtendedPasswordRules cannot extend. "
                    + "Derive that class from ExtendedPasswordOptions instead of PasswordOptions.",
                ]);
        }

        return new ExtendedPasswordOptions
        {
            RequiredLength = source.RequiredLength,
            RequiredUniqueChars = source.RequiredUniqueChars,
            RequireNonAlphanumeric = source.RequireNonAlphanumeric,
            RequireLowercase = source.RequireLowercase,
            RequireUppercase = source.RequireUppercase,
            RequireDigit = source.RequireDigit,
        };
    }
}
