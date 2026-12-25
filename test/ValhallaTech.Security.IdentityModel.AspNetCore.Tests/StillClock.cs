using System;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>A clock that shows noon until a test moves it.</summary>
internal sealed class StillClock : TimeProvider
{
    /// <summary>The time that the clock shows.</summary>
    internal DateTimeOffset Now { get; set; } = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <inheritdoc/>
    public override DateTimeOffset GetUtcNow() => Now;
}
