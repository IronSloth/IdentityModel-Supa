using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Keeps the keys of one issuer, and reads them again when <see cref="IssuerKeySchedule"/> says so. Only a request starts
/// a read. Threads can share it.
/// </summary>
/// <param name="readKeys">Reads the keys by key ID. Null, or an exception, is a failed read.</param>
/// <param name="makeParameters">Makes the settings that check a token with one key only.</param>
/// <param name="clock">The app's clock.</param>
internal sealed class IssuerKeySource(
    Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> readKeys,
    Func<IssuerKey, TokenValidationParameters> makeParameters,
    TimeProvider clock)
{
    private readonly Lock _lock = new();

    /// <summary>The point from which the timer of the clock is measured.</summary>
    private readonly long _origin = clock.GetTimestamp();

    /// <summary>The keys of the last successful read, whatever their age. Only the one running read replaces them.</summary>
    private Dictionary<string, IssuerKeySettings> _keys = new(StringComparer.Ordinal);

    /// <summary>When the last successful read started. The issuer can withdraw a key while its answer is on the way.</summary>
    private Moment? _lastSuccessfulRead;
    private Moment? _lastReadStarted;

    /// <summary>Completes when the running read ends, and never fails. Null while no read runs.</summary>
    private TaskCompletionSource? _runningRead;
    private bool _hasLastReadFailed;
    private long _finishedReads;

    /// <summary>Finds a key that counts now. It waits for a read only when the key cannot be found without one.</summary>
    /// <param name="keyId">The key ID of a token.</param>
    /// <param name="ct">Ends the wait of this caller, and not the read.</param>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled during the wait.</exception>
    internal async ValueTask<IssuerKeyLookup> FindAsync(string keyId, CancellationToken ct)
    {
        IssuerKeyLookup lookup = Look(keyId, out Task? read);
        if (read is not null)
        {
            await read.WaitAsync(ct).ConfigureAwait(false);
            lookup = Look(keyId, out _);
        }

        return lookup;
    }

    /// <summary>Looks once, and starts a read when one is due.</summary>
    /// <param name="keyId">The key ID of a token.</param>
    /// <param name="read">The read to wait for before the next look, or null when this look is final.</param>
    private IssuerKeyLookup Look(string keyId, out Task? read)
    {
        // The clock is the app's code, so it never runs inside the lock.
        var now = new Moment(clock.GetUtcNow(), clock.GetElapsedTime(_origin, clock.GetTimestamp()));
        TaskCompletionSource? newRead = null;
        IssuerKeyLookup lookup;
        lock (_lock)
        {
            IssuerKeySettings? key = _keys.GetValueOrDefault(keyId);
            IssuerKeyStep step = IssuerKeySchedule.Decide(
                now.Utc,
                now.Utc - AgeOf(_lastSuccessfulRead, now),
                now.Utc - AgeOf(_lastReadStarted, now),
                _runningRead is not null,
                key is not null);
            if (step is IssuerKeyStep.StartReadAndWait or IssuerKeyStep.UseKeysAndStartRead)
            {
                _lastReadStarted = now;
                _runningRead = newRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            read = step is IssuerKeyStep.StartReadAndWait or IssuerKeyStep.WaitForRunningRead ? _runningRead?.Task : null;
            bool counts = step is IssuerKeyStep.UseKeys or IssuerKeyStep.UseKeysAndStartRead;
            lookup = new IssuerKeyLookup(counts ? key : null, _hasLastReadFailed, _finishedReads);
        }

        if (newRead is not null)
        {
            StartRead(newRead, now);
        }

        return lookup;
    }

    /// <summary>
    /// Measures an age by the date and by the timer of the clock, and gives the longer one. The date can be set back, and
    /// the timer can stand still while the machine sleeps.
    /// </summary>
    private static TimeSpan? AgeOf(Moment? past, Moment now)
    {
        if (past is not { } then)
        {
            return null;
        }

        TimeSpan byDate = now.Utc - then.Utc;
        TimeSpan byTimer = now.Timer - then.Timer;
        return byDate > byTimer ? byDate : byTimer;
    }

    /// <summary>Starts a read on this thread, and does not wait for it.</summary>
    private void StartRead(TaskCompletionSource read, Moment started)
    {
        // The read can outlive the request that starts it, so it keeps nothing that flows with that request.
        using (ExecutionContext.SuppressFlow())
        {
            _ = ReadAsync(read, started);
        }
    }

    private async Task ReadAsync(TaskCompletionSource read, Moment started)
    {
        Dictionary<string, IssuerKeySettings>? keys = null;
        try
        {
            if (await readKeys().ConfigureAwait(false) is { } published)
            {
                keys = MakeSettings(published);
            }
        }
        catch (Exception)
        {
            // Nobody may be waiting, so an error ends here. It is a failed read, and the next one can still start.
        }

        lock (_lock)
        {
            if (keys is not null)
            {
                _keys = keys;
                _lastSuccessfulRead = started;
            }

            _hasLastReadFailed = keys is null;
            _finishedReads++;
            _runningRead = null;
        }

        read.SetResult();
    }

    /// <summary>Makes the settings of each key. A key that did not change keeps the ones that it has.</summary>
    private Dictionary<string, IssuerKeySettings> MakeSettings(IReadOnlyDictionary<string, IssuerKey> published)
    {
        var settings = new Dictionary<string, IssuerKeySettings>(StringComparer.Ordinal);
        foreach ((string keyId, IssuerKey key) in published)
        {
            IssuerKeySettings? known = _keys.GetValueOrDefault(keyId);
            settings.Add(
                keyId,
                known?.IsFor(key) is true ? known : new IssuerKeySettings(key, makeParameters(key)));
        }

        return settings;
    }

    /// <summary>One time on both parts of the app's clock.</summary>
    private readonly record struct Moment(DateTimeOffset Utc, TimeSpan Timer);
}
