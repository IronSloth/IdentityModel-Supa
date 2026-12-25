using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>What <see cref="SingleCopyProofRecord"/> does when the clock's date goes ahead and comes back.</summary>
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

    /// <summary>The end of the last dropped one is a year away, but the record does not wait for it.</summary>
    [Fact(DisplayName = "SingleCopyProofRecord: works again after the keep time when the date was a year ahead")]
    public async Task Should_WorkAgainAfterTheKeepTime_When_TheDateWasAYearAhead()
    {
        DateTimeOffset ahead = _start.AddYears(1);
        DateTimeOffset back = _start + TimeSpan.FromSeconds(10);
        await ShouldBeNewAsync("first", _start);
        await ShouldBeNewAsync("ahead-1", ahead);
        await ShouldBeNewAsync("ahead-2", ahead + s_keepFor);

        await ShouldThrowAsync("first", back);
        await ShouldThrowAsync("first", back + TimeSpan.FromSeconds(100));
        await ShouldThrowAsync("first", back + s_noAnswerFor);

        await ShouldBeNewAsync("next", back + s_noAnswerFor + s_moment);
        (await AddAsync("next", back + s_noAnswerFor + s_moment)).Should().BeFalse("the record works again");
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
