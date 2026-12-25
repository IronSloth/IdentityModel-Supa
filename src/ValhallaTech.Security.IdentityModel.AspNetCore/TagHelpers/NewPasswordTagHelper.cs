// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.
// Modified by ValhallaTech: this file was changed from the original.

using System;
using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.TagHelpers;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.Options;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.TagHelpers;

/// <summary>
/// Creates an input element with a type of "password", autocomplete of "new-password",
/// and transforms ASP.NET Identity password validation rules into the passwordrule attribute.
/// </summary>
[HtmlTargetElement("newpassword", TagStructure = TagStructure.WithoutEndTag)]
public class NewPasswordTagHelper : InputTagHelper
{
    internal IdentityOptions Options { get; }

    /// <summary>
    /// Creates a new <see cref="NewPasswordTagHelper"/>.
    /// </summary>
    /// <param name="generator">The <see cref="IHtmlGenerator"/>. Cannot be null.</param>
    /// <param name="optionsAccessor">
    /// Gives the <see cref="IdentityOptions"/>. Neither the accessor nor its value can be null.
    /// </param>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    /// <exception cref="ArgumentException">The value of <paramref name="optionsAccessor"/> is null.</exception>
    public NewPasswordTagHelper(
        IHtmlGenerator generator,
        IOptions<IdentityOptions> optionsAccessor) : base(generator)
    {
        ArgumentNullException.ThrowIfNull(generator);
        ArgumentNullException.ThrowIfNull(optionsAccessor);

        Options = optionsAccessor.Value
            ?? throw new ArgumentException("The value of the accessor is null.", nameof(optionsAccessor));
    }

    /// <summary>
    /// Writes the input element, with the password rules for the browser.
    /// </summary>
    /// <remarks>
    /// The input always has the type "password", whatever type the page author writes. Attributes that this helper does not
    /// set are passed through as the page author wrote them, as ASP.NET Core documents for its tag helpers.
    /// </remarks>
    /// <param name="context">The tag as it is in the page. Cannot be null.</param>
    /// <param name="output">The element to write. Cannot be null.</param>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    /// <exception cref="InvalidOperationException">The tag has no <c>asp-for</c> attribute.</exception>
    /// <exception cref="OptionsValidationException">A password setting is invalid. The message names it.</exception>
    public override void Process(TagHelperContext context, TagHelperOutput output)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(output);
        PasswordRuleSet.ThrowIfInvalid(Options.Password);

        // Set before the base helper runs, so that the helper renders a password input.
        InputTypeName = "password";
        output.Attributes.SetAttribute("type", "password");
        ProcessInputTag(context, output);

        output.TagName = "input";
        output.Attributes.SetAttribute("type", "password");
        output.Attributes.SetAttribute("autocomplete", "new-password");
        output.Attributes.SetAttribute("autocorrect", "off");
        output.Attributes.SetAttribute("autocapitalize", "off");

        ProcessIdentityPasswordRules(Options.Password, output);
    }

    internal virtual void ProcessIdentityPasswordRules(PasswordOptions options, TagHelperOutput output)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(output);

        var passwordRules = new StringBuilder();
        passwordRules.AppendFormat(CultureInfo.CurrentCulture, "minlength: {0};", options.RequiredLength);

        if (options.RequireLowercase)
        {
            passwordRules.Append(" required: lower;");
        }

        if (options.RequireUppercase)
        {
            passwordRules.Append(" required: upper;");
        }

        if (options.RequireDigit)
        {
            passwordRules.Append(" required: digit;");
        }

        if (options.RequireNonAlphanumeric)
        {
            passwordRules.Append(" required: special;");
        }

        if (options is ExtendedPasswordOptions extendedOptions)
        {
            if (extendedOptions.MaxLength.HasValue && 0 < extendedOptions.MaxLength)
            {
                passwordRules.AppendFormat(CultureInfo.CurrentCulture, " maxlength: {0};", extendedOptions.MaxLength);
                output.Attributes.SetAttribute("maxlength", extendedOptions.MaxLength);
            }

            if (extendedOptions.MaxConsecutiveChars.HasValue && 0 <= extendedOptions.MaxConsecutiveChars)
            {
                passwordRules.AppendFormat(CultureInfo.CurrentCulture, " max-consecutive: {0};", extendedOptions.MaxConsecutiveChars);
            }
        }

        output.Attributes.SetAttribute("passwordrules", passwordRules.ToString());
        output.Attributes.SetAttribute("minlength", options.RequiredLength);
    }

    internal virtual void ProcessInputTag(TagHelperContext context, TagHelperOutput output)
    {
        if (For is null)
        {
            throw new InvalidOperationException("The <newpassword> tag needs an asp-for attribute.");
        }

        base.Process(context, output);
    }
}
