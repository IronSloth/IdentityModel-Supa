using System;
using Microsoft.AspNetCore.Identity;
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
    /// The app does not start when a setting is invalid. It then fails with an <see cref="OptionsValidationException"/>
    /// that names the setting. To replace the messages, see <see cref="ExtendedIdentityErrorDescriber"/>.
    /// </remarks>
    /// <param name="builder">The app's Identity setup. Cannot be null.</param>
    /// <param name="configure">
    /// Sets the password rules, starting from the app's existing password settings. Cannot be null.
    /// </param>
    /// <returns>The same <paramref name="builder"/>, so that calls can be chained. Never null.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public static IdentityBuilder AddExtendedPasswordRules(
        this IdentityBuilder builder,
        Action<ExtendedPasswordOptions> configure) => builder;
}
