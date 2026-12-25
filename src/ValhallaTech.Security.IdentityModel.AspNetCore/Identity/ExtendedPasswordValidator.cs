// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.
// Modified by ValhallaTech: this file was changed from the original.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Checks a password against the maximum length and the maximum repeat count of <see cref="ExtendedPasswordOptions"/>.
/// </summary>
/// <typeparam name="TUser">The app's user type.</typeparam>
public class ExtendedPasswordValidator<TUser> : IPasswordValidator<TUser> where TUser : class
{
    /// <summary>
    /// Creates a validator.
    /// </summary>
    /// <param name="errors">
    /// Supplies the messages when it is an <see cref="ExtendedIdentityErrorDescriber"/>. Null, or any other describer,
    /// means the default messages.
    /// </param>
    public ExtendedPasswordValidator(IdentityErrorDescriber? errors = null)
    {
    }

    /// <summary>Creates a validator with the default messages. Moq needs a constructor without parameters.</summary>
    internal ExtendedPasswordValidator() : this(null)
    {
    }

    /// <summary>
    /// Checks the password against the maximum length and the maximum repeat count.
    /// </summary>
    /// <param name="manager">
    /// The user manager that holds the password settings. Cannot be null. When its settings are not
    /// <see cref="ExtendedPasswordOptions"/>, every password passes.
    /// </param>
    /// <param name="user">The user the password is for. Cannot be null.</param>
    /// <param name="password">
    /// The password to check. It may be empty, because the required length is another rule. Null is an argument error.
    /// </param>
    /// <returns>Success, or one error for each broken rule. Never null.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    /// <exception cref="OptionsValidationException">A password setting is invalid. The message names it.</exception>
    public Task<IdentityResult> ValidateAsync(UserManager<TUser> manager, TUser user, string? password)
    {
        ArgumentNullException.ThrowIfNull(manager);
        ArgumentNullException.ThrowIfNull(password);

        var errors = new List<IdentityError>();

        if (manager.Options.Password is ExtendedPasswordOptions options)
        {
            if (options.MaxLength.HasValue && 0 < options.MaxLength && options.MaxLength < password.Length)
            {
                errors.Add(new IdentityError
                {
                    Code = "PasswordTooLong",
                    Description = $"Passwords must be no longer than {options.MaxLength} characters"
                });
            }

            if (options.MaxConsecutiveChars.HasValue
                && 0 <= options.MaxConsecutiveChars
                && HasConsecutiveCharacters(password, options.MaxConsecutiveChars.Value))
            {
                errors.Add(new IdentityError
                {
                    Code = "TooManyConsecutiveCharacters",
                    Description = $"Password must not contain more than {options.MaxConsecutiveChars} consecutive characters"
                });
            }
        }

        return Task.FromResult(errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed(errors.ToArray()));
    }

    /// <summary>
    /// Checks whether the password has too many identical characters in a row.
    /// </summary>
    /// <remarks>
    /// Upper and lower case count as different characters. A character that takes two UTF-16 code units, such as an
    /// emoji, never counts as repeated.
    /// </remarks>
    /// <param name="password">The password to check. Cannot be null. An empty password has no repeats.</param>
    /// <param name="maxConsecutive">
    /// The highest number of identical characters allowed in a row. A value below 1 counts as 1.
    /// </param>
    /// <returns>True when a character repeats more times in a row than allowed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is null.</exception>
    public virtual bool HasConsecutiveCharacters(string password, int maxConsecutive)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new ArgumentNullException(nameof(password));
        }

        int invalidAmount = 1;
        if (1 < maxConsecutive)
        {
            invalidAmount = maxConsecutive;
        }

        // Adapted from https://codereview.stackexchange.com/questions/102568/checking-if-a-text-contains-n-consecutive-repeating-characters
        return Regex.IsMatch(password,"(.)\\1{"+ invalidAmount + "}");
    }
}
