using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>What the API answers and logs when the record of used proofs fails, and when it asks for that record.</summary>
public class ProofRecordDetailTests
{
    private static readonly TimeSpan s_timeLimit = TimeSpan.FromSeconds(2);

    /// <summary>The whole answer while the record fails. It has no challenge.</summary>
    private static readonly DPoPAnswer s_unavailable =
        new(StatusCodes.Status503ServiceUnavailable, string.Empty, string.Empty, 0);

    /// <summary>
    /// The caller learns that the API is unavailable, and nothing about its token or proof. The app's log gets one error,
    /// without the message of the record's exception.
    /// </summary>
    [Fact(DisplayName = "DPoP API: a failed record gives 503 without a challenge and one error without any part of the request")]
    public async Task Should_GiveNoChallengeAndLogNoSecret_When_TheRecordThrows()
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
        DPoPRequest request = caller.GoodRequest();
        record.Failure = _ => throw new InvalidOperationException($"no record for {request}");

        await api.ShouldAnswerAsync(request, s_unavailable, "a good request while the record fails");

        string[] parts =
        [
            .. request.Authorization.ToString()["DPoP ".Length..].Split('.'),
            .. request.Proofs.ToString().Split('.'),
            "no record for",
        ];
        log.PackageEvents.Should().ContainSingle(entry => entry.Level == LogLevel.Error)
            .Which.Text.Should().Contain(nameof(InvalidOperationException));
        log.Events.Select(entry => entry.Text).Should().AllSatisfy(text => text.Should().NotContainAny(parts));
    }

    /// <summary>
    /// The app's record may block its thread and not look at the cancellation. The request still ends after 2 seconds, and
    /// the answer that comes later changes nothing.
    /// </summary>
    [Fact(DisplayName = "DPoP API: a record that blocks its thread does not hold the request and its late answer has no effect")]
    public async Task Should_AnswerUnavailable_When_TheRecordBlocksItsThread()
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
        using var release = new ManualResetEventSlim();
        var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var answered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        record.Failure = _ =>
        {
            asked.SetResult();
            release.Wait(TimeSpan.FromSeconds(60), CancellationToken.None);
            answered.SetResult();

            return ValueTask.FromResult(true);
        };

        // On another thread, so that this test goes on also when the API blocks the thread of its caller.
        Task<DPoPAnswer> sending = Task.Run(
            () => api.SendAsync(caller.GoodRequest()),
            TestContext.Current.CancellationToken);
        await asked.Task;
        for (int moves = 0; moves < 100 && !sending.IsCompleted; moves++)
        {
            scenario.Clock.Advance(s_timeLimit);
            await Task.WhenAny(sending, Task.Delay(TimeSpan.FromMilliseconds(20), TestContext.Current.CancellationToken));
        }

        bool isAnsweredWhileBlocked = sending.IsCompleted;
        release.Set();
        await answered.Task;
        DPoPAnswer answer = await sending;
        record.Failure = null;

        isAnsweredWhileBlocked.Should().BeTrue("the API must stop waiting for the record");
        answer.Should().Be(s_unavailable);
        await api.ShouldAcceptGoodRequestAsync(caller);
        log.PackageEvents.Should().ContainSingle(entry => entry.Level >= LogLevel.Warning);
    }

    /// <summary>The whole app has one record, which it gets before the first request.</summary>
    [Fact(DisplayName = "DPoP API: asks for the shared record once when the app starts")]
    public async Task Should_AskForTheRecordOnce_When_TheAppStarts()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        int calls = 0;
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions
            {
                SharedProofRecord = _ =>
                {
                    calls++;

                    return new SharedRecord(scenario.Clock);
                },
            });

        int callsAtStart = calls;
        await api.ShouldAcceptGoodRequestAsync(caller);
        await api.ShouldAcceptGoodRequestAsync(caller);

        callsAtStart.Should().Be(1);
        calls.Should().Be(1);
    }
}
