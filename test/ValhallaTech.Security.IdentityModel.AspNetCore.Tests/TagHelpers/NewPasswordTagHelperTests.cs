// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.
// Modified by ValhallaTech: this file was changed from the original.

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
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

/// <summary>Unit tests of <see cref="NewPasswordTagHelper"/>.</summary>
// A null-forgiving "!" in this class passes null on purpose, to test what the helper does with it.
public class NewPasswordTagHelperTests
{
    private readonly Mock<IHtmlGenerator> _mockHtmlGenerator = new Mock<IHtmlGenerator>();
    private Mock<IOptions<IdentityOptions>> _mockOptionsAccessor = new Mock<IOptions<IdentityOptions>>();

    private readonly TagHelperContext _testContext = new TagHelperContext("newpassword", new TagHelperAttributeList(), new Dictionary<object, object>(), "123");
    private readonly TagHelperOutput _testOutput = new TagHelperOutput("newpassword", new TagHelperAttributeList(), (b, encoder) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));

    /// <summary>Gives each test its own default Identity options.</summary>
    public NewPasswordTagHelperTests()
    {
        _mockOptionsAccessor.Setup(x => x.Value).Returns(new IdentityOptions());
    }

    private NewPasswordTagHelper CreateSut()
    {
        return new NewPasswordTagHelper(_mockHtmlGenerator.Object, _mockOptionsAccessor?.Object!);
    }

    private Mock<NewPasswordTagHelper> CreateMockedSut()
    {
        var sut = new Mock<NewPasswordTagHelper>(_mockHtmlGenerator.Object, _mockOptionsAccessor?.Object!) { CallBase = true };
        sut.Setup(x => x.ProcessInputTag(It.IsAny<TagHelperContext>(), It.IsAny<TagHelperOutput>()));
        sut.Setup(x => x.ProcessIdentityPasswordRules(It.IsAny<PasswordOptions>(), It.IsAny<TagHelperOutput>()));
        return sut;
    }

    /// <summary>A missing options accessor is an argument error.</summary>
    [Fact]
    [SuppressMessage("Style", "IDE1006", Justification = "The kept upstream tests keep their names.")]
    public void ctor_WhenOptionsAccessorIsNull_ExpectNullOptions()
    {
        _mockOptionsAccessor = null!;
        Action act = () => CreateSut();

        act.Should().ThrowExactly<ArgumentNullException>();
    }

    /// <summary>An accessor that returns no options is an argument error.</summary>
    [Fact]
    [SuppressMessage("Style", "IDE1006", Justification = "The kept upstream tests keep their names.")]
    public void ctor_WhenOptionsAccessorReturnsNullIsNull_ExpectNullOptions()
    {
        _mockOptionsAccessor.Setup(x => x.Value).Returns((IdentityOptions)null!);
        Action act = () => CreateSut();

        act.Should().Throw<ArgumentException>();
    }

    /// <summary>A missing context is an argument error.</summary>
    [Fact]
    public void Process_WhenTagHelperContextIsNull_ExpectArgumentNullException()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        Action act = () => sut.Object.Process(null!, _testOutput);

        act.Should().ThrowExactly<ArgumentNullException>();
    }

    /// <summary>A missing output is an argument error.</summary>
    [Fact]
    public void Process_WhenTagHelperOutputIsNull_ExpectArgumentNullException()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        Action act = () => sut.Object.Process(_testContext, null!);

        act.Should().ThrowExactly<ArgumentNullException>();
    }

    /// <summary>Attributes that the helper does not own are kept.</summary>
    [Fact]
    public void Process_ExpectExistingAttributesUnmodified()
    {
        _testOutput.Attributes.SetAttribute("name", "password");
        _testOutput.Attributes.SetAttribute("aria-label", "Password");
        _testOutput.Attributes.SetAttribute("required", "required");

        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);

        _testOutput.Attributes["name"].Value.Should().Be("password");
        _testOutput.Attributes["aria-label"].Value.Should().Be("Password");
        _testOutput.Attributes["required"].Value.Should().Be("required");
    }

    /// <summary>The tag becomes an input element.</summary>
    [Fact]
    public void Process_ExpectInputTag()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);
        _testOutput.TagName.Should().Be("input");
    }

    /// <summary>The input has the password type.</summary>
    [Fact]
    public void Process_ExpectTypeOfPassword()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);
        _testOutput.Attributes["type"].Value.Should().Be("password");
    }

    /// <summary>A type set by the page is replaced with the password type.</summary>
    [Fact]
    public void Process_WithExistingType_ExpectTypeOfPassword()
    {
        _testOutput.Attributes.SetAttribute("type", "text");

        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);

        _testOutput.Attributes["type"].Value.Should().Be("password");
    }

    /// <summary>The browser is told that this is a new password.</summary>
    [Fact]
    public void Process_ExpectAutoCompleteOfNewPassword()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);
        _testOutput.Attributes["autocomplete"].Value.Should().Be("new-password");
    }

    /// <summary>Autocorrect is off.</summary>
    [Fact]
    public void Process_ExpectAutoCorrectDisabled()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);
        _testOutput.Attributes["autocorrect"].Value.Should().Be("off");
    }

    /// <summary>Autocapitalize is off.</summary>
    [Fact]
    public void Process_ExpectAutoCapitalizeDisabled()
    {
        Mock<NewPasswordTagHelper> sut = CreateMockedSut();
        sut.Object.Process(_testContext, _testOutput);
        _testOutput.Attributes["autocapitalize"].Value.Should().Be("off");
    }

    /// <summary>Missing options are an argument error.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenOptionsAreNull_ExpectArgumentNullException()
    {
        NewPasswordTagHelper sut = CreateSut();
        Action act = () => sut.ProcessIdentityPasswordRules(null!, _testOutput);

        act.Should().ThrowExactly<ArgumentNullException>();
    }

    /// <summary>A missing output is an argument error.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenTagHelperOutputIsNull_ExpectArgumentNullException()
    {
        NewPasswordTagHelper sut = CreateSut();
        Action act = () => sut.ProcessIdentityPasswordRules(new PasswordOptions(), null!);

        act.Should().ThrowExactly<ArgumentNullException>();
    }

    /// <summary>The required length is in the rules and in the minlength attribute.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(6)]
    [InlineData(42)]
    [InlineData(255)]
    public void ProcessIdentityPasswordRules_ExpectCorrectRequiredLengthAttributes(int expectedMinLength)
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequiredLength = expectedMinLength };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain($"minlength: {expectedMinLength};");
        _testOutput.Attributes["minlength"].Value.Should().Be(expectedMinLength);
    }

    /// <summary>A required lowercase letter is in the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireLowercaseIsTrue_ExpectRequiredLowerAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireLowercase = true };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain("required: lower;");
    }

    /// <summary>A lowercase letter that is not required is left out of the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireLowercaseIsFalse_ExpectNoRequiredLowerAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireLowercase = false };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("required: lower;");
    }

    /// <summary>A required uppercase letter is in the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireUppercaseIsTrue_ExpectRequiredUpperAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireUppercase = true };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain("required: upper;");
    }

    /// <summary>An uppercase letter that is not required is left out of the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireUppercaseIsFalse_ExpectNoRequiredUpperAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireUppercase = false };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("required: upper;");
    }

    /// <summary>A required digit is in the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireDigitIsTrue_ExpectRequiredDigitAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireDigit = true };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain("required: digit;");
    }

    /// <summary>A digit that is not required is left out of the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireDigitIsFalse_ExpectNoRequiredDigitAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireDigit = false };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("required: digit;");
    }

    /// <summary>A required special character is in the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireNonAlphanumericIsTrue_ExpectRequiredCharactersAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireNonAlphanumeric = true };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain("required: special;");
    }

    /// <summary>A special character that is not required is left out of the rules.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenRequireNonAlphanumericIsFalse_ExpectNoRequiredCharactersAttribute()
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new PasswordOptions { RequireNonAlphanumeric = false };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("required: [");
    }

    /// <summary>A maximum length is in the rules and in the maxlength attribute.</summary>
    [Fact]
    public void ProcessIdentityPasswordRules_WhenExtendedOptionsWithMaxLength_ExpectMaxLengthAttribute()
    {
        int expectedMaxLength = 42;

        NewPasswordTagHelper sut = CreateSut();
        var options = new ExtendedPasswordOptions { MaxLength = expectedMaxLength };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain($"maxlength: {expectedMaxLength};");
        _testOutput.Attributes["maxlength"].Value.Should().Be(expectedMaxLength);
    }

    /// <summary>A maximum length that is missing or below 1 is left out.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(-1)]
    public void ProcessIdentityPasswordRules_WhenExtendedOptionsWithInvalidMaxLength_ExpectNoMaxLengthAttribute(int? expectedMaxLength)
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new ExtendedPasswordOptions { MaxLength = expectedMaxLength };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("maxlength");
        _testOutput.Attributes["maxlength"].Should().BeNull();
    }

    /// <summary>A limit on repeated characters is in the rules.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void ProcessIdentityPasswordRules_WhenExtendedOptionsWithMaxConsecutiveChars_ExpectMaxConsecutiveCharsAttribute(int? expectedMaxConsecutiveChars)
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new ExtendedPasswordOptions { MaxConsecutiveChars = expectedMaxConsecutiveChars };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().Contain($"max-consecutive: {expectedMaxConsecutiveChars};");
    }

    /// <summary>A limit on repeated characters that is missing or below 0 is left out.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData(-1)]
    public void ProcessIdentityPasswordRules_WhenExtendedOptionsWithInvalidMaxConsecutiveChars_ExpectNoMaxConsecutiveCharsAttribute(int? expectedMaxConsecutiveChars)
    {
        NewPasswordTagHelper sut = CreateSut();
        var options = new ExtendedPasswordOptions { MaxConsecutiveChars = expectedMaxConsecutiveChars };

        sut.ProcessIdentityPasswordRules(options, _testOutput);

        _testOutput.Attributes["passwordrules"].Value.As<string>().Should().NotContain("max-consecutive");
    }
}
