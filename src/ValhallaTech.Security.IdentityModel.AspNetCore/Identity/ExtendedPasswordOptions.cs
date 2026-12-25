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
    /// The maximum length of the password.
    /// </summary>
    public int? MaxLength { get; set; }

    /// <summary>
    /// The maximum number of consecutive identical characters allowed in the password.
    /// </summary>
    public int? MaxConsecutiveChars { get; set; }
}
