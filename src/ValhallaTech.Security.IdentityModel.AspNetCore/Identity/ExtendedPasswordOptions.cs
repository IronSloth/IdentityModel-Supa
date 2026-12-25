// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.
// Modified by ValhallaTech: this file was changed from the original.

using Microsoft.AspNetCore.Identity;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

/// <summary>
/// Extends <see cref="PasswordOptions"/> to support all passwordrules attribute values.
/// </summary>
public class ExtendedPasswordOptions : PasswordOptions
{
    /// <summary>
    /// The highest number of characters a password may have. Null, the default, means no limit.
    /// </summary>
    /// <remarks>
    /// A value of 0 or less, or below <see cref="PasswordOptions.RequiredLength"/>, is invalid. Set it in
    /// <see cref="ExtendedPasswordExtensions.AddExtendedPasswordRules"/>.
    /// </remarks>
    public int? MaxLength { get; set; }

    /// <summary>
    /// The highest number of identical characters allowed in a row. Null, the default, means no limit.
    /// </summary>
    /// <remarks>
    /// A value of 0 or less is invalid. Set it in <see cref="ExtendedPasswordExtensions.AddExtendedPasswordRules"/>.
    /// </remarks>
    public int? MaxConsecutiveChars { get; set; }
}
