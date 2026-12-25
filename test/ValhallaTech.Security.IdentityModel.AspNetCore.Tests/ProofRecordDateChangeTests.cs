using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>What <see cref="SingleCopyProofRecord"/> does when the clock's date goes ahead and comes back.</summary>
[SuppressMessage("Security", "CA5394", Justification = "The random dates must be the same in every run.")]
public class ProofRecordDateChangeTests
{
    private static readonly TimeSpan s_keepFor = TimeSpan.FromSeconds(180);

    /// <summary>How long after the first use of a dropped proof the record gives no answer.</summary>
    private static readonly TimeSpan s_noAnswerFor = TimeSpan.FromSeconds(150);

    private static readonly TimeSpan s_moment = TimeSpan.FromMilliseconds(1);

    private readonly StillClock _clock = new();
    private readonly DateTimeOffset _start;
    private readonly SingleCopyProofRecord _record;

    /// <summary>Makes an empty record.</summary>
    public ProofRecordDateChangeTests()
    {
        _start = _clock.Now;
        _record = new SingleCopyProofRecord(_clock);
    }

    /// <summary>The first proof has left the memory, so the record cannot answer while it can be recent.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: gives no answer while a proof that it dropped can be recent")]
    public async Task Should_Throw_When_TheDateComesBackToWhereADroppedProofIsRecent()
    {
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("ahead", _start + s_keepFor + TimeSpan.FromSeconds(1));

        await ShouldThrowAsync("first", _start + TimeSpan.FromSeconds(10));
        await ShouldThrowAsync("other", _start + TimeSpan.FromSeconds(10));
        await ShouldThrowAsync("first", _start + s_noAnswerFor);

        await ShouldBeNewAsync("next", _start + s_noAnswerFor + s_moment);
        (await AddAsync("next", _start + s_noAnswerFor + s_moment)).Should().BeFalse("the record works again");
    }

    /// <summary>A small correction of the clock, right after a proof has left the memory, changes nothing.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: answers when the date goes back by 29 seconds after a drop")]
    public async Task Should_Answer_When_TheDateGoesBackALittle()
    {
        DateTimeOffset end = _start + s_keepFor;
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("second", end);

        await ShouldBeNewAsync("next", end - TimeSpan.FromSeconds(29));
        (await AddAsync("second", end - TimeSpan.FromSeconds(29))).Should().BeFalse("the proof was used");
    }

    /// <summary>The record forgot a proof that was used a year ahead, so it waits until that proof is too old.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: gives no answer for a year when it dropped a proof from a year ahead")]
    public async Task Should_WaitForThatDate_When_TheDateWasAYearAhead()
    {
        DateTimeOffset ahead = _start.AddYears(1);
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("ahead-1", ahead);
        await ShouldBeNewAsync("ahead-2", ahead + s_keepFor);

        await ShouldThrowAsync("first", _start + TimeSpan.FromSeconds(10));
        await ShouldThrowAsync("next", _start + s_keepFor);
        await ShouldThrowAsync("next", _start.AddMonths(6));
        await ShouldThrowAsync("ahead-1", ahead + s_noAnswerFor);

        await ShouldBeNewAsync("next", ahead + s_noAnswerFor + s_moment);
        (await AddAsync("ahead-2", ahead + s_noAnswerFor + s_moment)).Should().BeFalse("the record still holds it");
    }

    /// <summary>The proof is used at the first date, and offered again at each later one.</summary>
    /// <param name="seconds">The dates, in seconds from the start.</param>
    [Theory(DisplayName = "SingleCopyProofRecord: never takes a proof as new again while it can be recent")]
    [InlineData(new[] { 0, 200, -1000, 20 })]
    [InlineData(new[] { 0, 200, -1000, -820, -640, 0, 60, 120 })]
    [InlineData(new[] { 400, 600, 200, 399, 400, 460, 520 })]
    [InlineData(new[] { 400, 600, 200, 351, 400, 460, 520 })]
    [InlineData(new[] { 400, 580, 400, 520 })]
    public async Task Should_NotTakeTheProofAsNew_When_TheDateMoves(int[] seconds)
    {
        await ShouldBeNewAsync("first", _start + TimeSpan.FromSeconds(seconds[0]));
        await ShouldBeNewAsync("other", _start + TimeSpan.FromSeconds(seconds[1]));

        foreach (int second in seconds[2..])
        {
            // It is recent until 120 seconds after its first use at the latest.
            (await TryAddAsync("first", _start + TimeSpan.FromSeconds(second)))
                .Should().NotBe(true, "the proof was used, and this is second {0}", second);
        }
    }

    /// <summary>A proof with a short time that leaves later does not make the record forget a later end.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: keeps the latest end when a proof with an earlier end leaves later")]
    public async Task Should_KeepTheLatestEnd_When_AnEarlierEndLeavesLater()
    {
        DateTimeOffset end = _start + s_keepFor;
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("second", end);
        _clock.Now = end - TimeSpan.FromSeconds(29);
        (await _record.TryAddAsync("short", TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken)).Should().BeTrue();
        await ShouldBeNewAsync("third", end);

        await ShouldThrowAsync("first", end - TimeSpan.FromSeconds(30));
    }

    /// <summary>
    /// Moves the date at random, ahead and back, and offers new proofs and earlier ones as long as they are recent. The
    /// callers have the API's date, or one that is up to 60 seconds away from it.
    /// </summary>
    [Fact(DisplayName = "SingleCopyProofRecord: takes no recent proof as new twice for any order of dates")]
    public async Task Should_TakeEachProofOnce_When_TheDateMovesAtRandom()
    {
        var random = new Random(20261225);
        int refused = 0;
        int unanswered = 0;
        for (int run = 0; run < 2_000; run++)
        {
            var clock = new StillClock();
            var record = new SingleCopyProofRecord(clock);
            List<(string Id, DateTimeOffset IssuedAt)> proofs = [];
            HashSet<string> taken = [];
            for (int step = 0; step < 60; step++)
            {
                clock.Now = NextDate(random, clock.Now, proofs);
                proofs.Add(($"{run}-{step}", clock.Now + TimeSpan.FromSeconds(random.Next(-60, 61))));
                foreach ((string id, DateTimeOffset issuedAt) in proofs.Where(proof => IsRecent(proof.IssuedAt, clock.Now)))
                {
                    switch (await TryAddAsync(record, id))
                    {
                        case true:
                            taken.Add(id).Should().BeTrue("{0} was used before, with iat {1:O}, at {2:O}", id, issuedAt, clock.Now);
                            break;
                        case false:
                            refused++;
                            break;
                        default:
                            unanswered += taken.Contains(id) ? 1 : 0;
                            break;
                    }
                }
            }
        }

        refused.Should().BePositive("the record must have seen used proofs that it holds");
        unanswered.Should().BePositive("the record must have seen used proofs while it cannot answer");
    }

    /// <summary>No proof has left the memory, so the record still knows them all.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: still knows a proof when the date was ahead for less than its time")]
    public async Task Should_StillKnowTheProof_When_TheDateWasAheadByLessThanTheKeepTime()
    {
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("ahead", _start + s_keepFor - s_moment);

        (await AddAsync("first", _start)).Should().BeFalse("the proof was used");
        await ShouldBeNewAsync("next", _start);
    }

    /// <summary>Goes a little ahead, or jumps in either direction, or goes to about the time of an earlier proof.</summary>
    private static DateTimeOffset NextDate(Random random, DateTimeOffset now, List<(string Id, DateTimeOffset IssuedAt)> proofs) =>
        random.Next(4) switch
        {
            0 => now + TimeSpan.FromSeconds(random.Next(-1_000, 1_001)),
            1 when proofs.Count > 0 =>
                proofs[random.Next(proofs.Count)].IssuedAt + TimeSpan.FromSeconds(random.Next(-60, 241)),
            _ => now + TimeSpan.FromSeconds(random.Next(100)),
        };

    /// <summary>Says whether the API gets as far as the record with a proof: its <c>iat</c> is at most 60 seconds away.</summary>
    private static bool IsRecent(DateTimeOffset issuedAt, DateTimeOffset now) =>
        ProofAge.IsRecent(issuedAt, now) && issuedAt - now <= TimeSpan.FromSeconds(60);

    /// <summary>Offers a proof. The result is null when the record gives no answer.</summary>
    private static async Task<bool?> TryAddAsync(SingleCopyProofRecord record, string proofId)
    {
        try
        {
            return await record.TryAddAsync(proofId, s_keepFor, TestContext.Current.CancellationToken);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private Task<bool?> TryAddAsync(string proofId, DateTimeOffset date)
    {
        _clock.Now = date;

        return TryAddAsync(_record, proofId);
    }

    private async Task ShouldBeNewAsync(string proofId, DateTimeOffset date) =>
        (await AddAsync(proofId, date)).Should().BeTrue("{0} is new at {1:O}", proofId, date);

    private async Task ShouldThrowAsync(string proofId, DateTimeOffset date) =>
        await FluentActions.Awaiting(() => AddAsync(proofId, date))
            .Should().ThrowAsync<InvalidOperationException>("the record cannot know {0} at {1:O}", proofId, date);

    private async Task<bool> AddAsync(string proofId, DateTimeOffset date)
    {
        _clock.Now = date;

        return await _record.TryAddAsync(proofId, s_keepFor, TestContext.Current.CancellationToken);
    }
}
