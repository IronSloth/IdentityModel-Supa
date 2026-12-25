using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-45: when the record of used proofs fails, the request is refused with 503 (AD-14).</summary>
[Trait("AC", "AC-45")]
public class RecordFailureTests
{
    private static readonly TimeSpan s_timeLimit = TimeSpan.FromSeconds(2);

    /// <summary>
    /// The record throws. The API answers 503, says so once in its log at Error, and works again as soon as the record does.
    /// </summary>
    [Fact(DisplayName = "AC-45: answers 503 while the record throws and works again without a restart")]
    public async Task Should_AnswerUnavailable_When_TheRecordThrows()
    {
        await using var scenario = new TokenScenario();
        using var log = new LogCollector();
        var caller = new DPoPCaller(scenario);
        var record = new SharedRecord(scenario.Clock);
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions { SharedProofRecord = _ => record },
            addServices: log.AddTo);
        await api.ShouldAcceptGoodRequestAsync(caller);

        record.Failure = _ => throw new InvalidOperationException("no record");
        DPoPAnswer answer = await api.SendAsync(caller.GoodRequest());
        record.Failure = null;

        ShouldBeUnavailable(answer);
        log.PackageEvents.Should().ContainSingle(entry => entry.Level >= LogLevel.Warning)
            .Which.Level.Should().Be(LogLevel.Error);
        await api.ShouldAcceptGoodRequestAsync(caller);
    }

    /// <summary>The record never answers. After 2 seconds on the app's clock, the API answers 503 and stops waiting.</summary>
    [Fact(DisplayName = "AC-45: answers 503 when the record gives no answer and works again without a restart")]
    public async Task Should_AnswerUnavailable_When_TheRecordNeverAnswers()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        var record = new SharedRecord(scenario.Clock);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario, record);
        await api.ShouldAcceptGoodRequestAsync(caller);
        var asked = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource<bool>();
        record.Failure = ct =>
        {
            asked.SetResult(ct);

            return new ValueTask<bool>(never.Task);
        };

        Task<DPoPAnswer> sending = api.SendAsync(caller.GoodRequest());
        await Task.WhenAny(asked.Task, sending);
        asked.Task.IsCompletedSuccessfully.Should().BeTrue("a good proof goes to the record");
        await MoveClockUntilDoneAsync(scenario, sending);
        record.Failure = null;

        sending.IsCompleted.Should().BeTrue("the API must stop waiting for the record");
        ShouldBeUnavailable(await sending);
        (await asked.Task).IsCancellationRequested.Should().BeTrue("nobody waits for the record any longer");
        await api.ShouldAcceptGoodRequestAsync(caller);
    }

    /// <summary>A slow record is no failure while it answers within 2 seconds.</summary>
    [Fact(DisplayName = "AC-45: accepts a good request when the record answers within 2 seconds")]
    public async Task Should_AcceptTheRequest_When_TheRecordAnswersInTime()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        var record = new SharedRecord(scenario.Clock);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario, record);
        await api.ShouldAcceptGoodRequestAsync(caller);
        var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var slow = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        record.Failure = _ =>
        {
            asked.SetResult();

            return new ValueTask<bool>(slow.Task);
        };

        Task<DPoPAnswer> sending = api.SendAsync(caller.GoodRequest());
        await Task.WhenAny(asked.Task, sending);
        scenario.Clock.Advance(s_timeLimit - TimeSpan.FromMilliseconds(100));
        slow.SetResult(true);

        (await sending).Should().Be(DPoPAnswer.Accepted);
    }

    /// <summary>
    /// Moves the clock by the time limit until the API answers. The API may start to count just after the record was asked,
    /// so one move can be too early. The number of moves only ends a test that would never end.
    /// </summary>
    private static async Task MoveClockUntilDoneAsync(TokenScenario scenario, Task sending)
    {
        for (int moves = 0; moves < 1_000 && !sending.IsCompleted; moves++)
        {
            scenario.Clock.Advance(s_timeLimit);
            await Task.WhenAny(sending, Task.Delay(TimeSpan.FromMilliseconds(20), TestContext.Current.CancellationToken));
        }
    }

    private static void ShouldBeUnavailable(DPoPAnswer answer)
    {
        answer.Status.Should().Be(StatusCodes.Status503ServiceUnavailable);
        answer.EndpointRuns.Should().Be(0);
        answer.Body.Should().NotContain(TokenScenario.Subject);
    }
}
