using System;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>What a request does about the keys of the token's issuer.</summary>
internal enum IssuerKeyStep
{
    /// <summary>No decision. The schedule never gives this answer, and a caller treats it as <see cref="Refuse"/>.</summary>
    None = 0,

    /// <summary>Refuse the token, without a read.</summary>
    Refuse,

    /// <summary>Use the keys as they are.</summary>
    UseKeys,

    /// <summary>Use the keys as they are, and start a read without waiting for it.</summary>
    UseKeysAndStartRead,

    /// <summary>Start a read, wait for it, and look for the key again.</summary>
    StartReadAndWait,

    /// <summary>Wait for the read that is already running, and look for the key again.</summary>
    WaitForRunningRead,
}

/// <summary>
/// Decides when the keys of one issuer still count, and when they are read again. It holds no state, so every case is one
/// call.
/// </summary>
internal static class IssuerKeySchedule
{
    /// <summary>Keys this old are read again while they are still used.</summary>
    internal static readonly TimeSpan s_readAgainAfter = TimeSpan.FromMinutes(30);

    /// <summary>Keys this old no longer count.</summary>
    internal static readonly TimeSpan s_trustedFor = TimeSpan.FromMinutes(60);

    /// <summary>The shortest time between the starts of two reads, whatever their cause.</summary>
    internal static readonly TimeSpan s_betweenReads = TimeSpan.FromMinutes(5);

    /// <summary>Decides what a request does about the issuer's keys.</summary>
    /// <param name="now">The time on the app's clock.</param>
    /// <param name="lastSuccessfulRead">The time of the last successful read, or null when no read has succeeded.</param>
    /// <param name="lastReadStarted">
    /// When the last read started, whatever became of it, or null when there was none.
    /// </param>
    /// <param name="isReadRunning">Whether the last read is still running.</param>
    /// <param name="isKeyIdKnown">
    /// Whether the token's key ID is among the keys of the last successful read, whatever their age.
    /// </param>
    /// <returns>The step for this request.</returns>
    internal static IssuerKeyStep Decide(
        DateTimeOffset now,
        DateTimeOffset? lastSuccessfulRead,
        DateTimeOffset? lastReadStarted,
        bool isReadRunning,
        bool isKeyIdKnown)
    {
        bool hasKey = isKeyIdKnown && now - lastSuccessfulRead < s_trustedFor;
        if (hasKey && now - lastSuccessfulRead < s_readAgainAfter)
        {
            return IssuerKeyStep.UseKeys;
        }

        // A clock can jump 5 minutes while a read runs, and that read is still the only one.
        if (isReadRunning)
        {
            return hasKey ? IssuerKeyStep.UseKeys : IssuerKeyStep.WaitForRunningRead;
        }

        if (now - lastReadStarted < s_betweenReads)
        {
            return hasKey ? IssuerKeyStep.UseKeys : IssuerKeyStep.Refuse;
        }

        return hasKey ? IssuerKeyStep.UseKeysAndStartRead : IssuerKeyStep.StartReadAndWait;
    }
}
