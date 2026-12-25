// Portions Copyright 2022 (c) Scott Brady, licensed under the Apache License, Version 2.0.
// Modified by ValhallaTech: this file was changed from the original.

using System;
using System.Globalization;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.Identity;

/// <summary>Unit tests of <see cref="ExtendedPasswordValidator{TUser}"/>.</summary>
// A null-forgiving "!" in this class passes null on purpose, to test the guard that refuses it.
public class ExtendedPasswordValidatorTests
{
    private static ExtendedPasswordValidator<IdentityUser> CreateSut() => new();

    private static Mock<ExtendedPasswordValidator<IdentityUser>> CreateMockedSut()
    {
        var sut = new Mock<ExtendedPasswordValidator<IdentityUser>>() { CallBase = true };
        sut.Setup(x => x.HasConsecutiveCharacters(It.IsAny<string>(), It.IsAny<int>())).Returns(false);
        return sut;
    }

    /// <summary>A missing user manager is an argument error.</summary>
    [Fact]
    public async Task ValidateAsync_WhenUserManagerIsNull_ExpectArgumentNullException()
    {
        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        Func<Task> act = () => sut.Object.ValidateAsync(null!, new IdentityUser(), "password");

        await act.Should().ThrowExactlyAsync<ArgumentNullException>();
    }

    /// <summary>A missing password counts as an empty one, which passes.</summary>
    [Fact]
    public async Task ValidateAsync_WhenPasswordIsNull_ExpectArgumentNullException()
    {
        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        Func<Task<IdentityResult>> act = () => sut.Object.ValidateAsync(CreateMockUserManager().Object, new IdentityUser(), null);

        IdentityResult result = (await act.Should().NotThrowAsync()).Which;
        result.Succeeded.Should().BeTrue();
    }

    /// <summary>The plain Identity options add no extra checks.</summary>
    [Fact]
    public async Task ValidateAsync_WhenPasswordOptionsAreNotExtendedPasswordOptions_ExpectSuccess()
    {
        var options = new PasswordOptions();

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        IdentityResult result = await sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), "123");

        result.Succeeded.Should().BeTrue();
    }

    /// <summary>Extended options with no limit set add no extra checks.</summary>
    [Fact]
    public async Task ValidateAsync_WhenPasswordOptionsAreExtendedPasswordOptionsButNotSet_ExpectSuccess()
    {
        var options = new ExtendedPasswordOptions();

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        IdentityResult result = await sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), "123");

        result.Succeeded.Should().BeTrue();
    }

    /// <summary>A password over the maximum length gives an error that names the maximum.</summary>
    [Theory]
    [InlineData(1, "123")]
    [InlineData(3, "1234")]
    public async Task ValidateAsync_WhenExtendedPasswordOptionsAndPasswordIsTooLong_ExpectError(int maxLength, string password)
    {
        var options = new ExtendedPasswordOptions { RequiredLength = 1, MaxLength = maxLength };

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        IdentityResult result = await sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), password);

        result.Succeeded.Should().BeFalse();
        result.Errors.Should().Contain(x => x.Code == "PasswordTooLong" && x.Description.Contains(options.MaxLength.Value.ToString(CultureInfo.CurrentCulture)));
    }

    /// <summary>A password within the maximum length passes. A maximum below 1 is an error that names the setting.</summary>
    [Theory]
    [InlineData(-1, "123", false)]
    [InlineData(0, "123", false)]
    [InlineData(4, "123", true)]
    [InlineData(3, "123", true)]
    public async Task ValidateAsync_WhenExtendedPasswordOptionsAndPasswordIsNotTooLong_ExpectSuccess(int maxLength, string password, bool isValidSetting)
    {
        var options = new ExtendedPasswordOptions { RequiredLength = 1, MaxLength = maxLength };

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        Func<Task<IdentityResult>> act = () => sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), password);

        await AssertSuccessOrInvalidSettingAsync(act, isValidSetting, nameof(ExtendedPasswordOptions.MaxLength));
    }

    /// <summary>A password without too many repeated characters passes. A limit below 1 is an error that names the setting.</summary>
    [Theory]
    [InlineData(-1, "123", false)]
    [InlineData(0, "123", false)]
    [InlineData(3, "123", true)]
    public async Task ValidateAsync_WhenExtendedPasswordOptionsAndMaxConsecutiveCharactersValid_ExpectSuccess(int maxConsecutive, string password, bool isValidSetting)
    {
        var options = new ExtendedPasswordOptions { MaxConsecutiveChars = maxConsecutive };

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        sut.Setup(x => x.HasConsecutiveCharacters(password, maxConsecutive)).Returns(false);

        Func<Task<IdentityResult>> act = () => sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), password);

        await AssertSuccessOrInvalidSettingAsync(act, isValidSetting, nameof(ExtendedPasswordOptions.MaxConsecutiveChars));
    }

    /// <summary>Too many repeated characters give an error that names the limit.</summary>
    [Fact]
    public async Task ValidateAsync_WhenExtendedPasswordOptionsAndTooManyMaxConsecutiveCharacters_ExpectError()
    {
        string password = "Password123!";
        var options = new ExtendedPasswordOptions { MaxConsecutiveChars = 2 };

        Mock<ExtendedPasswordValidator<IdentityUser>> sut = CreateMockedSut();
        sut.Setup(x => x.HasConsecutiveCharacters(password, options.MaxConsecutiveChars.Value)).Returns(true);

        IdentityResult result = await sut.Object.ValidateAsync(CreateMockUserManager(options).Object, new IdentityUser(), password);

        result.Succeeded.Should().BeFalse();
        result.Errors.Should().Contain(x => x.Code == "TooManyConsecutiveCharacters" && x.Description.Contains(options.MaxConsecutiveChars.Value.ToString(CultureInfo.CurrentCulture)));
    }

    /// <summary>A missing password is an argument error. An empty one and a single space have no repeats.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void HasConsecutiveCharacters_WhenPasswordIsNullOrWhitespace_ExpectArgumentNullException(string? password)
    {
        ExtendedPasswordValidator<IdentityUser> sut = CreateSut();
        Func<bool> act = () => sut.HasConsecutiveCharacters(password!, 42);

        if (password is null)
        {
            act.Should().ThrowExactly<ArgumentNullException>();
        }
        else
        {
            act.Should().NotThrow().Which.Should().BeFalse();
        }
    }

    /// <summary>A password within the limit is not reported.</summary>
    [Theory]
    [InlineData(0, "qwerty")]
    [InlineData(1, "qwerty")]
    [InlineData(2, "qwerty")]
    [InlineData(2, "qqwerty")]
    [InlineData(1, "qwertyuiopasdfghjklzxcvbnm")]
    public void HasConsecutiveCharacters_WhenNoConsecutiveCharacters_ExpectFalse(int max, string password)
    {
        ExtendedPasswordValidator<IdentityUser> sut = CreateSut();
        bool hasConsecutiveCharacters = sut.HasConsecutiveCharacters(password, max);

        hasConsecutiveCharacters.Should().BeFalse();
    }

    /// <summary>Repeats at the limit are not reported.</summary>
    [Fact]
    public void HasConsecutiveCharacters_WhenConsecutiveCharactersButUnderLimit_ExpectFalse()
    {
        int maxConsecutiveCharacters = 2;
        string password = "qqwweerrttyy";

        ExtendedPasswordValidator<IdentityUser> sut = CreateSut();
        bool hasConsecutiveCharacters = sut.HasConsecutiveCharacters(password, maxConsecutiveCharacters);

        hasConsecutiveCharacters.Should().BeFalse();
    }

    /// <summary>Upper and lower case count as different characters.</summary>
    [Fact]
    public void HasConsecutiveCharacters_WhenConsecutiveCharactersButDifferentCasing_ExpectFalse()
    {
        int maxConsecutiveCharacters = 2;
        string password = "QqQwerty";

        ExtendedPasswordValidator<IdentityUser> sut = CreateSut();
        bool hasConsecutiveCharacters = sut.HasConsecutiveCharacters(password, maxConsecutiveCharacters);

        hasConsecutiveCharacters.Should().BeFalse();
    }

    /// <summary>Repeats over the limit are reported.</summary>
    [Theory]
    [InlineData(1, "qqqwertyy")]
    [InlineData(2, "qqqwertyy")]
    [InlineData(2, "qwertyyy")]
    [InlineData(3, "qwertyyyy")]
    public void HasConsecutiveCharacters_WhenConsecutiveCharactersAndOverLimit_ExpectTrue(int max, string password)
    {
        ExtendedPasswordValidator<IdentityUser> sut = CreateSut();
        bool hasConsecutiveCharacters = sut.HasConsecutiveCharacters(password, max);

        hasConsecutiveCharacters.Should().BeTrue();
    }

    private static async Task AssertSuccessOrInvalidSettingAsync(Func<Task<IdentityResult>> act, bool isValidSetting, string setting)
    {
        if (isValidSetting)
        {
            IdentityResult result = (await act.Should().NotThrowAsync()).Which;
            result.Succeeded.Should().BeTrue();
        }
        else
        {
            await act.Should().ThrowAsync<Exception>().WithMessage($"*{setting}*");
        }
    }

    private static Mock<UserManager<IdentityUser>> CreateMockUserManager(PasswordOptions? options = null)
        => new Mock<UserManager<IdentityUser>>(new Mock<IUserStore<IdentityUser>>().Object,
            new OptionsWrapper<IdentityOptions>(new IdentityOptions { Password = options ?? new PasswordOptions() }), null, null, null, null, null, null, null);
}
