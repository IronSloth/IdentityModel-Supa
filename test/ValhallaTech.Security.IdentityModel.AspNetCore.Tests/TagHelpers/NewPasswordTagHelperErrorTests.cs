using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using ValhallaTech.Security.IdentityModel.AspNetCore.TagHelpers;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.TagHelpers;

/// <summary>Checks the errors of a <c>newpassword</c> tag that cannot be rendered.</summary>
public class NewPasswordTagHelperErrorTests
{
    private readonly TagHelperContext _context = new("newpassword", [], new Dictionary<object, object>(), "id");
    private readonly TagHelperOutput _output = new(
        "newpassword",
        [],
        (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));

    /// <summary>A tag without <c>asp-for</c> gives an error that names the attribute.</summary>
    [Fact]
    public void Should_NameTheAttribute_When_TagHasNoAspFor()
    {
        NewPasswordTagHelper helper = CreateHelper(new PasswordOptions());
        Action act = () => helper.Process(_context, _output);

        act.Should().ThrowExactly<InvalidOperationException>().WithMessage("*asp-for*");
    }

    /// <summary>An invalid setting gives an error before the tag writes anything.</summary>
    [Fact]
    public void Should_WriteNothing_When_SettingIsInvalid()
    {
        NewPasswordTagHelper helper = CreateHelper(new ExtendedPasswordOptions { MaxLength = 0 });
        Action act = () => helper.Process(_context, _output);

        act.Should().ThrowExactly<OptionsValidationException>().WithMessage("*MaxLength*");
        _output.TagName.Should().Be("newpassword");
        _output.Attributes.Should().BeEmpty();
    }

    private static NewPasswordTagHelper CreateHelper(PasswordOptions password)
        => new(new Mock<IHtmlGenerator>().Object, Options.Create(new IdentityOptions { Password = password }));
}
