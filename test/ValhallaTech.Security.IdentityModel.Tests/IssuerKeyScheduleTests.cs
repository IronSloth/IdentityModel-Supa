using System;
using System.Collections.Generic;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="IssuerKeySchedule"/>: every row of the table of how issuer keys are read.</summary>
public class IssuerKeyScheduleTests
{
    private static readonly Dictionary<string, Case> s_rows = new()
    {
        // Under 30 minutes old and the kid is known: whenever the last read started.
        ["uses keys of 0:00"] = new(Ago(0, 0), Ago(0, 0), false, true, IssuerKeyStep.UseKeys),
        ["uses keys of 29:59"] = new(Ago(29, 59), Ago(29, 59), false, true, IssuerKeyStep.UseKeys),
        ["uses keys of 29:59 during a read"] = new(Ago(29, 59), Ago(0, 1), true, true, IssuerKeyStep.UseKeys),

        // 30 to under 60 minutes old and the kid is known: the last read started 5 minutes ago or more.
        ["uses keys of 30:00 and starts a read"] =
            new(Ago(30, 0), Ago(30, 0), false, true, IssuerKeyStep.UseKeysAndStartRead),
        ["uses keys of 59:59 and starts a read 5:00 after the last one"] =
            new(Ago(59, 59), Ago(5, 0), false, true, IssuerKeyStep.UseKeysAndStartRead),

        // 30 to under 60 minutes old and the kid is known: the last read started under 5 minutes ago.
        ["uses keys of 30:00 when a read started 4:59 ago"] =
            new(Ago(30, 0), Ago(4, 59), false, true, IssuerKeyStep.UseKeys),
        ["uses keys of 59:59 during a read"] = new(Ago(59, 59), Ago(0, 1), true, true, IssuerKeyStep.UseKeys),

        // Under 60 minutes old and the kid is unknown: the last read started 5 minutes ago or more.
        ["reads and waits for an unknown kid with keys of 5:00"] =
            new(Ago(5, 0), Ago(5, 0), false, false, IssuerKeyStep.StartReadAndWait),
        ["reads and waits for an unknown kid with keys of 59:59"] =
            new(Ago(59, 59), Ago(5, 0), false, false, IssuerKeyStep.StartReadAndWait),

        // 60 minutes old or more or never read: the last read started 5 minutes ago or more or never.
        ["reads and waits with keys of 60:00"] =
            new(Ago(60, 0), Ago(5, 0), false, true, IssuerKeyStep.StartReadAndWait),
        ["reads and waits with keys of 60:00 and an unknown kid"] =
            new(Ago(60, 0), Ago(60, 0), false, false, IssuerKeyStep.StartReadAndWait),
        ["reads and waits without keys 5:00 after the last read"] =
            new(null, Ago(5, 0), false, false, IssuerKeyStep.StartReadAndWait),
        ["reads and waits when nothing was ever read"] = new(null, null, false, false, IssuerKeyStep.StartReadAndWait),

        // The kid is unknown or the keys are expired or missing: the last read started under 5 minutes ago and is finished.
        ["refuses an unknown kid 4:59 after the last read"] =
            new(Ago(4, 59), Ago(4, 59), false, false, IssuerKeyStep.Refuse),
        ["refuses with keys of 60:00 4:59 after the last read"] =
            new(Ago(60, 0), Ago(4, 59), false, true, IssuerKeyStep.Refuse),
        ["refuses without keys 4:59 after the last read"] = new(null, Ago(4, 59), false, false, IssuerKeyStep.Refuse),

        // The kid is unknown or the keys are expired or missing: the last read started under 5 minutes ago and still runs.
        ["waits for the running read with an unknown kid"] =
            new(Ago(10, 0), Ago(0, 1), true, false, IssuerKeyStep.WaitForRunningRead),
        ["waits for the running read with keys of 60:00"] =
            new(Ago(60, 0), Ago(0, 1), true, true, IssuerKeyStep.WaitForRunningRead),
        ["waits for the running read without keys"] =
            new(null, Ago(0, 1), true, false, IssuerKeyStep.WaitForRunningRead),

        // Only one read runs at a time: also when the clock jumps 5 minutes while it runs.
        ["uses keys of 30:00 during a read that started 5:00 ago"] =
            new(Ago(30, 0), Ago(5, 0), true, true, IssuerKeyStep.UseKeys),
        ["waits for the running read that started 5:00 ago"] =
            new(Ago(60, 0), Ago(5, 0), true, true, IssuerKeyStep.WaitForRunningRead),
    };

    /// <summary>One case for each side of each limit in the table. The times are ages in minutes and seconds.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Named(s_rows.Keys);

    /// <summary>The step follows from the two times, the running read and the key ID.</summary>
    [Theory(DisplayName = "IssuerKeySchedule")]
    [MemberData(nameof(Rows))]
    public void Should_GiveTheStepOfTheTable_When_ARequestComes(string row)
    {
        Case given = s_rows[row];

        IssuerKeyStep step = IssuerKeySchedule.Decide(
            TestClock.s_noon,
            given.LastSuccessfulRead,
            given.LastReadStarted,
            given.IsReadRunning,
            given.IsKeyIdKnown);

        step.Should().Be(given.Expected);
    }

    private static DateTimeOffset Ago(int minutes, int seconds) => TestClock.s_noon - new TimeSpan(0, minutes, seconds);

    /// <summary>What <see cref="IssuerKeySchedule"/> gets, and the step that it must give.</summary>
    private sealed record Case(
        DateTimeOffset? LastSuccessfulRead,
        DateTimeOffset? LastReadStarted,
        bool IsReadRunning,
        bool IsKeyIdKnown,
        IssuerKeyStep Expected);
}
