using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="SingleCopyProofRecord"/>.</summary>
public class SingleCopyProofRecordTests
{
    private static readonly TimeSpan s_keepFor = TimeSpan.FromSeconds(180);

    private readonly StillClock _clock = new();
    private readonly SingleCopyProofRecord _record;

    /// <summary>Makes an empty record.</summary>
    public SingleCopyProofRecordTests() => _record = new SingleCopyProofRecord(_clock);

    /// <summary>A proof is new once. Other proofs stay new, also one whose ID differs in letter case only.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: adds each proof once")]
    public async Task Should_AddOnce_When_TheSameProofComesAgain()
    {
        bool isFirstNew = await AddAsync("proof-a");
        bool isSecondNew = await AddAsync("proof-a");
        bool isOtherNew = await AddAsync("proof-b");
        bool isOtherCaseNew = await AddAsync("PROOF-A");

        new[] { isFirstNew, isSecondNew, isOtherNew, isOtherCaseNew }.Should().Equal(true, false, true, true);
        _record.Count.Should().Be(3);
    }

    /// <summary>A proof is held until its time is over, and then it can be added again.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: holds a proof for the time it is given")]
    public async Task Should_HoldTheProof_When_ItsTimeIsNotOver()
    {
        DateTimeOffset start = _clock.Now;

        bool isNewAtStart = await AddAsync("proof");
        _clock.Now = start + s_keepFor - TimeSpan.FromMilliseconds(1);
        bool isNewJustBefore = await AddAsync("proof");
        _clock.Now = start + s_keepFor + TimeSpan.FromMilliseconds(1);
        bool isNewJustAfter = await AddAsync("proof");

        new[] { isNewAtStart, isNewJustBefore, isNewJustAfter }.Should().Equal(true, false, true);
    }

    /// <summary>Each proof has its own time.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: gives each proof its own time")]
    public async Task Should_KeepTimesApart_When_ProofsAreHeldForDifferentTimes()
    {
        bool isLongNew = await AddAsync("long", 100);
        bool isShortNew = await AddAsync("short", 10);
        _clock.Now += TimeSpan.FromSeconds(50);
        bool isLongNewAgain = await AddAsync("long", 100);
        bool isShortNewAgain = await AddAsync("short", 10);

        new[] { isLongNew, isShortNew, isLongNewAgain, isShortNewAgain }.Should().Equal(true, true, false, true);
    }

    /// <summary>The memory does not grow: proofs whose time is over leave with the next call.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: drops every proof whose time is over with the next call")]
    public async Task Should_DropOldProofs_When_AnotherProofComes()
    {
        for (int i = 0; i < 100; i++)
        {
            await AddAsync($"old-{i}");
        }

        int countBefore = _record.Count;
        _clock.Now += s_keepFor + TimeSpan.FromSeconds(1);
        await AddAsync("new");

        countBefore.Should().Be(100);
        _record.Count.Should().Be(1);
    }

    /// <summary>
    /// Many calls at the same time add a proof exactly once, for a proof that was never there and for one whose time is over.
    /// </summary>
    [Fact(DisplayName = "SingleCopyProofRecord: adds a proof once when many calls come at the same time")]
    public async Task Should_AddOnce_When_ManyCallsComeAtTheSameTime()
    {
        const int Proofs = 50;

        int[] added = await AddTogetherAsync(Proofs);
        _clock.Now += s_keepFor + TimeSpan.FromSeconds(1);
        int[] addedAgain = await AddTogetherAsync(Proofs);

        added.Should().HaveCount(Proofs).And.OnlyContain(count => count == 1);
        addedAgain.Should().HaveCount(Proofs).And.OnlyContain(count => count == 1);
        _record.Count.Should().Be(Proofs);
    }

    /// <summary>Offers each proof from 8 threads that start together, and counts how often it was new.</summary>
    private async Task<int[]> AddTogetherAsync(int proofs)
    {
        const int Threads = 8;
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        int[] added = new int[proofs];
        using var start = new Barrier(Threads);

        void OfferEachProof()
        {
            for (int proof = 0; proof < proofs; proof++)
            {
                start.SignalAndWait(cancellationToken);
                ValueTask<bool> adding = _record.TryAddAsync($"proof-{proof}", s_keepFor, cancellationToken);

                // The record is in memory, so it answers at once. Any other answer does not count.
                if (adding.IsCompletedSuccessfully && adding.Result)
                {
                    Interlocked.Increment(ref added[proof]);
                }
            }
        }

        // Each caller has a thread of its own, because it waits for the others.
        IEnumerable<Task> callers = Enumerable.Range(0, Threads).Select(_ => Task.Factory.StartNew(
            OfferEachProof,
            cancellationToken,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default));
        await Task.WhenAll(callers);

        return added;
    }

    private async Task<bool> AddAsync(string proofId, int seconds = 180) =>
        await _record.TryAddAsync(proofId, TimeSpan.FromSeconds(seconds), TestContext.Current.CancellationToken);
}
