using System;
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
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    internal static IReadOnlyList<string> FindErrors(PasswordOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options is not ExtendedPasswordOptions extended)
        {
            return [];
        }

        var errors = new List<string>();

        if (extended.MaxLength <= 0)
        {
            errors.Add($"MaxLength is {extended.MaxLength}. It must be 1 or more, or null for no limit.");
        }
        else if (extended.MaxLength < extended.RequiredLength)
        {
            errors.Add($"MaxLength is {extended.MaxLength}, which is below the RequiredLength of {extended.RequiredLength}.");
        }

        if (extended.MaxConsecutiveChars <= 0)
        {
            errors.Add(
                $"MaxConsecutiveChars is {extended.MaxConsecutiveChars}. It must be 1 or more, or null for no limit.");
        }

        return errors;
    }

    /// <summary>Throws when <see cref="FindErrors"/> finds an invalid setting.</summary>
    /// <param name="options">The settings to check. Cannot be null.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="OptionsValidationException">A setting is invalid. The message names it.</exception>
    internal static void ThrowIfInvalid(PasswordOptions options)
    {
        IReadOnlyList<string> errors = FindErrors(options);

        if (errors.Count > 0)
        {
            throw new OptionsValidationException(Options.DefaultName, typeof(IdentityOptions), errors);
        }
    }
}
