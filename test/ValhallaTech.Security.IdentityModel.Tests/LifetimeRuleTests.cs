using System;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="LifetimeRule"/>.</summary>
public class LifetimeRuleTests
{
    /// <summary>A token is current up to 60 seconds outside its times.</summary>
    [Theory(DisplayName = "LifetimeRule: allows")]
    [InlineData(null, 600, Label = "no nbf")]
    [InlineData(-10, 600, Label = "a time between nbf and exp")]
    [InlineData(null, -59, Label = "exp 59 seconds ago")]
    [InlineData(59, 600, Label = "nbf 59 seconds ahead")]
    public void Should_BeCurrent_When_TimesAllowIt(int? notBefore, int? expires)
    {
        bool isCurrent = LifetimeRule.IsCurrent(FromNow(notBefore), FromNow(expires), TestClock.s_noon);

        isCurrent.Should().BeTrue();
    }

    /// <summary>A token without an end, outside its times, or that ends before it starts is not current.</summary>
    [Theory(DisplayName = "LifetimeRule: refuses")]
    [InlineData(null, null, Label = "no exp")]
    [InlineData(null, -61, Label = "exp 61 seconds ago")]
    [InlineData(61, 600, Label = "nbf 61 seconds ahead")]
    [InlineData(20, -20, Label = "nbf later than exp")]
    public void Should_NotBeCurrent_When_TimesDoNotAllowIt(int? notBefore, int? expires)
    {
        LifetimeRule.IsCurrent(null, FromNow(600), TestClock.s_noon).Should().BeTrue("the control token is current");

        bool isCurrent = LifetimeRule.IsCurrent(FromNow(notBefore), FromNow(expires), TestClock.s_noon);

        isCurrent.Should().BeFalse();
    }

    /// <summary>The app's clock may show the time of any time zone.</summary>
    [Fact(DisplayName = "LifetimeRule: compares moments and not clock faces")]
    public void Should_BeCurrent_When_ClockHasAnOffset()
    {
        DateTimeOffset now = TestClock.s_noon.ToOffset(TimeSpan.FromHours(5));

        bool isCurrent = LifetimeRule.IsCurrent(FromNow(0), FromNow(600), now);

        isCurrent.Should().BeTrue();
    }

    /// <summary>The first and last possible times cause no error.</summary>
    [Fact(DisplayName = "LifetimeRule: allows the first and last possible times")]
    public void Should_BeCurrent_When_TimesAreTheLargestPossible()
    {
        var first = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
        var last = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc);

        bool isCurrent = LifetimeRule.IsCurrent(first, last, TestClock.s_noon);

        isCurrent.Should().BeTrue();
    }

    private static DateTime? FromNow(int? seconds) =>
        seconds is null ? null : TestClock.s_noon.UtcDateTime.AddSeconds(seconds.Value);
}
