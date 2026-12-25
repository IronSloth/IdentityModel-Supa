using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.TagHelpers;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.TagHelpers;

/// <summary>Checks the rules that a <c>newpassword</c> tag writes for the browser.</summary>
public class NewPasswordTagHelperRuleTests
{
    /// <summary>The rule for a special character is there exactly when one is required.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Should_WriteTheSpecialRuleOnlyThen_When_ASpecialCharacterIsRequired(bool isRequired)
    {
        var output = new TagHelperOutput(
            "newpassword",
            [],
            (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));
        var helper = new NewPasswordTagHelper(new Mock<IHtmlGenerator>().Object, Options.Create(new IdentityOptions()));

        helper.ProcessIdentityPasswordRules(new PasswordOptions { RequireNonAlphanumeric = isRequired }, output);

        string expected = "minlength: 6; required: lower; required: upper; required: digit;";
        output.Attributes["passwordrules"].Value.Should().Be(isRequired ? $"{expected} required: special;" : expected);
    }
}
