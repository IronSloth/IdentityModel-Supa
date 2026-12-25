using System;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="ProofAge"/>.</summary>
public class ProofAgeTests
{
    private static readonly DateTimeOffset s_now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <summary>A proof is recent up to and including 60 seconds, and a proof from the future always is.</summary>
    [Theory(DisplayName = "ProofAge: accepts")]
    [InlineData(0, Label = "a proof made now")]
    [InlineData(59 * TimeSpan.TicksPerSecond, Label = "59 seconds")]
    [InlineData((60 * TimeSpan.TicksPerSecond) - 1, Label = "just under 60 seconds")]
    [InlineData(60 * TimeSpan.TicksPerSecond, Label = "60 seconds")]
    [InlineData(-60 * TimeSpan.TicksPerSecond, Label = "a proof from 60 seconds ahead")]
    [InlineData(-TimeSpan.TicksPerDay, Label = "a proof from a day ahead")]
    public void Should_BeRecent_When_TheProofIsAtMostSixtySecondsOld(long ageInTicks)
    {
        bool isRecent = ProofAge.IsRecent(s_now.AddTicks(-ageInTicks), s_now);

        isRecent.Should().BeTrue();
    }

    /// <summary>One moment over 60 seconds is too old. Each row first shows that 60 seconds are fine.</summary>
    [Theory(DisplayName = "ProofAge: refuses")]
    [InlineData((60 * TimeSpan.TicksPerSecond) + 1, Label = "just over 60 seconds")]
    [InlineData(605 * TimeSpan.TicksPerSecond / 10, Label = "60 and a half seconds")]
    [InlineData(61 * TimeSpan.TicksPerSecond, Label = "61 seconds")]
    [InlineData(TimeSpan.TicksPerDay, Label = "a day")]
    public void Should_NotBeRecent_When_TheProofIsOlderThanSixtySeconds(long ageInTicks)
    {
        bool control = ProofAge.IsRecent(s_now.AddSeconds(-60), s_now);
        bool isRecent = ProofAge.IsRecent(s_now.AddTicks(-ageInTicks), s_now);

        control.Should().BeTrue("60 seconds are allowed");
        isRecent.Should().BeFalse();
    }
}
