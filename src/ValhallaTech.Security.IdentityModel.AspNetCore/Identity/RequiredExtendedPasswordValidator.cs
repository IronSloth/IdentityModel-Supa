using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// The check that <see cref="ExtendedPasswordExtensions.AddExtendedPasswordRules"/> adds. It works like
/// <see cref="ExtendedPasswordValidator{TUser}"/>, but it requires <see cref="ExtendedPasswordOptions"/>.
/// </summary>
/// <typeparam name="TUser">The app's user type.</typeparam>
internal sealed class RequiredExtendedPasswordValidator<TUser> : IPasswordValidator<TUser> where TUser : class
{
    private readonly ExtendedPasswordValidator<TUser> _validator;

    /// <summary>Creates a validator.</summary>
    /// <param name="errors">Supplies the messages, as in <see cref="ExtendedPasswordValidator{TUser}"/>.</param>
    public RequiredExtendedPasswordValidator(IdentityErrorDescriber? errors = null)
    {
        _validator = new ExtendedPasswordValidator<TUser>(errors);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException">
    /// <paramref name="manager"/> or <paramref name="user"/> is null.
    /// </exception>
    /// <exception cref="OptionsValidationException">
    /// The settings of <paramref name="manager"/> are not <see cref="ExtendedPasswordOptions"/>, or one is invalid.
    /// </exception>
    public Task<IdentityResult> ValidateAsync(UserManager<TUser> manager, TUser user, string? password)
    {
        ArgumentNullException.ThrowIfNull(manager);

        // The startup check sees the settings of the options system. The user manager may hold another object.
        if (manager.Options.Password is not ExtendedPasswordOptions)
        {
            throw new OptionsValidationException(
                Options.DefaultName,
                typeof(IdentityOptions),
                [
                    "AddExtendedPasswordRules needs ExtendedPasswordOptions, but UserManager.Options.Password is another "
                    + "type. Change the settings of the existing object instead of replacing it.",
                ]);
        }

        return _validator.ValidateAsync(manager, user, password);
    }
}
