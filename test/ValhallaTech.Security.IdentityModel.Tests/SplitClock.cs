using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// A clock whose date and timer move apart, only when the test moves them. The date starts at <see cref="TestClock.s_noon"/>.
/// Timers follow the timer, as they do on the system clock.
/// </summary>
internal sealed class SplitClock : TimeProvider
{
    private readonly Lock _lock = new();
    private readonly List<ManualTimer> _timers = [];
    private DateTimeOffset _date = TestClock.s_noon;
    private TimeSpan _timer;

    /// <inheritdoc/>
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    /// <inheritdoc/>
    public override DateTimeOffset GetUtcNow()
    {
        lock (_lock)
        {
            return _date;
        }
    }

    /// <inheritdoc/>
    public override long GetTimestamp()
    {
        lock (_lock)
        {
            return _timer.Ticks;
        }
    }

    /// <inheritdoc/>
    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(this, () => callback(state));
        timer.Change(dueTime, period);
        lock (_lock)
        {
            _timers.Add(timer);
        }

        return timer;
    }

    /// <summary>Moves the date and the timer by the same time.</summary>
    internal void Move(TimeSpan time) => Move(time, time);

    /// <summary>Moves the date and the timer apart. A date can move back.</summary>
    internal void Move(TimeSpan date, TimeSpan timer)
    {
        ManualTimer[] due;
        lock (_lock)
        {
            _date += date;
            _timer += timer;
            due = [.. _timers.Where(entry => entry.Due <= _timer)];
        }

        foreach (ManualTimer entry in due)
        {
            entry.RunOnce();
        }
    }

    /// <summary>A timer that runs once.</summary>
    /// <param name="clock">The clock that the timer follows.</param>
    /// <param name="run">What the timer does.</param>
    private sealed class ManualTimer(SplitClock clock, Action run) : ITimer
    {
        /// <summary>When the timer runs, or null when it does not.</summary>
        internal TimeSpan? Due { get; private set; }

        /// <inheritdoc/>
        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (clock._lock)
            {
                Due = dueTime == Timeout.InfiniteTimeSpan ? null : clock._timer + dueTime;
            }

            return true;
        }

        /// <inheritdoc/>
        public void Dispose() => Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

        /// <inheritdoc/>
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }

        /// <summary>Runs the timer, and never again.</summary>
        internal void RunOnce()
        {
            Dispose();
            run();
        }
    }
}
