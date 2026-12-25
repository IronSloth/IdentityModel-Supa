using Microsoft.AspNetCore.Identity;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Adds the messages of the extended password rules to those of ASP.NET Core Identity.
/// </summary>
/// <remarks>
/// To replace or translate the messages, derive from this class, override its methods, and register the derived class
/// with <see cref="IdentityBuilder.AddErrorDescriber{TDescriber}"/>. That call can come before or after
/// <see cref="ExtendedPasswordExtensions.AddExtendedPasswordRules"/>.
/// </remarks>
public class ExtendedIdentityErrorDescriber : IdentityErrorDescriber
{
    /// <summary>
    /// Describes a password that is longer than the maximum length.
    /// </summary>
    /// <param name="maxLength">The highest number of characters a password may have.</param>
    /// <returns>An error with the code <c>PasswordTooLong</c>. Never null.</returns>
    public virtual IdentityError PasswordTooLong(int maxLength) => new()
    {
        Code = nameof(PasswordTooLong),
        Description = $"Passwords must be no longer than {maxLength} characters.",
    };

    /// <summary>
    /// Describes a password that repeats one character too many times in a row.
    /// </summary>
    /// <param name="maxConsecutiveChars">The highest number of identical characters allowed in a row.</param>
    /// <returns>An error with the code <c>TooManyConsecutiveCharacters</c>. Never null.</returns>
    public virtual IdentityError TooManyConsecutiveCharacters(int maxConsecutiveChars) => new()
    {
        Code = nameof(TooManyConsecutiveCharacters),
        Description = $"Passwords must not contain more than {maxConsecutiveChars} identical characters in a row.",
    };
}
