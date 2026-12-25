using System.Collections.Generic;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Checks the password settings of an app that calls <see cref="ExtendedPasswordExtensions.AddExtendedPasswordRules"/>.
/// The options system runs it after every change that the app registers, so the order of the app's calls does not matter.
/// </summary>
internal sealed class ExtendedPasswordStartupCheck : IValidateOptions<IdentityOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, IdentityOptions options)
    {
        // The one step sets only the options without a name, which are the ones that UserManager uses.
        if (name != Options.DefaultName)
        {
            return ValidateOptionsResult.Skip;
        }

        if (options.Password is not ExtendedPasswordOptions password)
        {
            return ValidateOptionsResult.Fail(
                "IdentityOptions.Password was replaced after AddExtendedPasswordRules with an object that is not "
                + "ExtendedPasswordOptions. Change the settings of the existing object instead.");
        }

        IReadOnlyList<string> errors = PasswordRuleSet.FindErrors(password);

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
