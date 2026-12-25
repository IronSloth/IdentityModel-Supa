using System;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>A clock that stands still at the time that the test gives it.</summary>
/// <param name="now">The time that the clock shows.</param>
internal sealed class TestClock(DateTimeOffset now) : TimeProvider
{
    /// <summary>A whole second, for tests in which the exact time does not matter.</summary>
    internal static readonly DateTimeOffset s_noon = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <inheritdoc/>
    public override DateTimeOffset GetUtcNow() => now;
}
