using System;
using System.Collections.Generic;
using System.Linq;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.Identity;

/// <summary>Unit tests of <see cref="PasswordRuleSet"/>.</summary>
public class PasswordRuleSetTests
{
    /// <summary>An invalid setting gives one message, which names it.</summary>
    [Theory]
    [InlineData(6, 0, null, new[] { "MaxLength" })]
    [InlineData(6, -1, null, new[] { "MaxLength" })]
    [InlineData(6, null, 0, new[] { "MaxConsecutiveChars" })]
    [InlineData(6, null, -1, new[] { "MaxConsecutiveChars" })]
    [InlineData(12, 10, null, new[] { "MaxLength", "RequiredLength" })]
    public void Should_GiveOneMessageThatNamesTheSetting_When_SettingIsInvalid(
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars,
        string[] names)
    {
        ExtendedPasswordOptions options = CreateOptions(requiredLength, maxLength, maxConsecutiveChars);

        IReadOnlyList<string> errors = PasswordRuleSet.FindErrors(options);

        errors.Should().ContainSingle().Which.Should().ContainAll(names);
    }

    /// <summary>Each invalid setting gets its own message.</summary>
    [Fact]
    public void Should_GiveOneMessageForEachSetting_When_BothLimitsAreInvalid()
    {
        ExtendedPasswordOptions options = CreateOptions(requiredLength: 6, maxLength: 0, maxConsecutiveChars: 0);

        IReadOnlyList<string> errors = PasswordRuleSet.FindErrors(options);

        errors.Should().HaveCount(2);
        errors.Should().ContainSingle(error => error.Contains("MaxLength", StringComparison.Ordinal));
        errors.Should().ContainSingle(error => error.Contains("MaxConsecutiveChars", StringComparison.Ordinal));
    }

    /// <summary>A maximum length is valid from the required length up.</summary>
    [Fact]
    public void Should_RejectOnlyLengthsBelowTheRequiredLength_When_MaximumIsNearIt()
    {
        int[] maximums = [7, 8, 9];

        int[] invalid = [.. maximums.Where(maximum => PasswordRuleSet.FindErrors(CreateOptions(8, maximum, null)).Count > 0)];

        invalid.Should().Equal(7);
    }

    /// <summary>A repeat limit is valid from 1 up.</summary>
    [Fact]
    public void Should_RejectOnlyLimitsBelowOne_When_RepeatLimitIsNearOne()
    {
        int[] limits = [-1, 0, 1, 2];

        int[] invalid = [.. limits.Where(limit => PasswordRuleSet.FindErrors(CreateOptions(8, null, limit)).Count > 0)];

        invalid.Should().Equal(-1, 0);
    }

    /// <summary>The exception for an invalid setting names it.</summary>
    [Fact]
    public void Should_ThrowWithTheNameOfTheSetting_When_SettingIsInvalid()
    {
        ExtendedPasswordOptions options = CreateOptions(requiredLength: 6, maxLength: 0, maxConsecutiveChars: null);
        Action act = () => PasswordRuleSet.ThrowIfInvalid(options);

        act.Should().Throw<Exception>().WithMessage("*MaxLength*");
    }

    private static ExtendedPasswordOptions CreateOptions(int requiredLength, int? maxLength, int? maxConsecutiveChars)
        => new() { RequiredLength = requiredLength, MaxLength = maxLength, MaxConsecutiveChars = maxConsecutiveChars };
}
