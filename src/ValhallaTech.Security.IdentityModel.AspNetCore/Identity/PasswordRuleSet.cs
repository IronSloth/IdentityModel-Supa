using System.Collections.Generic;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Decides whether password settings are valid. The startup check, the validator and the form tag all ask this class.
/// </summary>
internal static class PasswordRuleSet
{
    /// <summary>Finds every invalid setting.</summary>
    /// <param name="options">
    /// The settings to check. Cannot be null. Settings that are not <see cref="ExtendedPasswordOptions"/> are always valid.
    /// </param>
    /// <returns>
    /// One message for each invalid setting, which names the setting. When the maximum length is below the required
    /// length, the message names both. Empty when the settings are valid, and never null.
    /// </returns>
    internal static IReadOnlyList<string> FindErrors(PasswordOptions options) => [];

    /// <summary>Throws when <see cref="FindErrors"/> finds an invalid setting.</summary>
    /// <param name="options">The settings to check. Cannot be null.</param>
    /// <exception cref="OptionsValidationException">A setting is invalid. The message names it.</exception>
    internal static void ThrowIfInvalid(PasswordOptions options)
    {
    }
}
