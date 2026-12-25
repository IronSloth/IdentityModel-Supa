using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// Unit tests of <see cref="DPoPProofStep"/> for the scheme of the request, for a canceled request, and for the times that a
/// proof can have next to its <c>iat</c>.
/// </summary>
public sealed class DPoPProofRequestTests : IDisposable
{
    /// <summary>The JSON text of the claim in each row, made from the time now, and whether the proof counts.</summary>
    private static readonly Dictionary<string, (string Claim, Func<long, string> Value, bool IsGood)> s_times = new()
    {
        ["accepts a proof whose exp lies ahead"] = ("exp", now => $"{now + 1}", true),
        ["accepts a proof whose exp passed 59 seconds ago"] = ("exp", now => $"{now - 59}", true),
        ["refuses a proof whose exp passed 60 seconds ago"] = ("exp", now => $"{now - 60}", false),
        ["accepts a proof whose exp is the last possible second"] = ("exp", _ => "253402300799", true),
        ["refuses a proof whose exp is after the last possible second"] = ("exp", _ => "253402300800", false),
        ["refuses a proof whose exp has a fraction"] = ("exp", now => $"{now + 30}.5", false),
        ["refuses a proof whose exp is text"] = ("exp", now => $"\"{now + 30}\"", false),
        ["refuses a proof whose exp is null"] = ("exp", _ => "null", false),
        ["accepts a proof whose nbf has passed"] = ("nbf", now => $"{now - 1}", true),
        ["accepts a proof whose nbf lies 60 seconds ahead"] = ("nbf", now => $"{now + 60}", true),
        ["refuses a proof whose nbf lies 61 seconds ahead"] = ("nbf", now => $"{now + 61}", false),
        ["refuses a proof whose nbf is before the first possible second"] = ("nbf", _ => "-62135596801", false),
        ["refuses a proof whose nbf has a fraction"] = ("nbf", now => $"{now - 30}.5", false),
        ["refuses a proof whose nbf is text"] = ("nbf", now => $"\"{now - 30}\"", false),
        ["refuses a proof whose nbf is null"] = ("nbf", _ => "null", false),
        ["refuses a proof whose nbf is later than its exp"] = ("exp", now => $"{now + 10},\"nbf\":{now + 11}", false),
    };

    private readonly ProofScenario _scenario = new();

    /// <summary>One case per time.</summary>
    public static IEnumerable<TheoryDataRow<string>> TimeRows => s_times.Keys.Select(row => new TheoryDataRow<string>(row)
    {
        TestDisplayName = $"DPoPProofStep: {row}",
        Label = string.Empty,
    });

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>
    /// A proof can have an <c>exp</c> and an <c>nbf</c>, as every JWT can. They then hold, with the limits of a token's times.
    /// </summary>
    [Theory]
    [MemberData(nameof(TimeRows))]
    public async Task Should_KeepToTheTimes_When_TheProofHasThem(string row)
    {
        (string claim, Func<long, string> value, bool isGood) = s_times[row];
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        string token = _scenario.NewToken();
        ProofDraft good = _scenario.NewProof(token);
        string claims = good.Claims.ToJsonString();
        string changed = $"{claims[..^1]},\"{claim}\":{value(_scenario.Clock.Now.ToUnixTimeSeconds())}}}";
        string proof = ProofDraft.Sign(good.Header.ToJsonString(), changed, _scenario.Caller);

        DPoPProofResult result = await _scenario.CheckAsync(step, token, proof);

        if (isGood)
        {
            result.Should().Be(new DPoPProofResult(DPoPProofOutcome.Accepted, null), "these are the claims: {0}", changed);
        }
        else
        {
            ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, proof);
            _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
        }
    }

    /// <summary>The scheme is a part of the address, so a proof counts only for the scheme that it names.</summary>
    /// <param name="named">The scheme in the proof.</param>
    /// <param name="used">The scheme of the request.</param>
    [Theory(DisplayName = "DPoPProofStep: refuses a proof for the same address with another scheme")]
    [InlineData("https", "http")]
    [InlineData("http", "https")]
    public async Task Should_RefuseTheProof_When_ItNamesAnotherScheme(string named, string used)
    {
        DPoPProofStep step = _scenario.NewStep();
        string token = _scenario.NewToken();
        string NewProof() => _scenario.NewProof(token).WithClaim("htu", $"{named}://api.test/me").SignedBy(_scenario.Caller);
        await _scenario.ShouldAcceptAsync(step, token, NewProof(), $"{named} for {named}", request => request.Scheme = named);
        string proof = NewProof();

        DPoPProofResult result = await _scenario.CheckAsync(step, token, proof, request => request.Scheme = used);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, proof);
    }

    /// <summary>
    /// The record never answers and does not look at its token, and the time limit never comes. Only the canceled request can
    /// end the wait.
    /// </summary>
    [Fact(DisplayName = "DPoPProofStep: stops waiting for the record when the request is canceled")]
    public async Task Should_StopWaiting_When_TheRequestIsCanceled()
    {
        using var request = new CancellationTokenSource();
        var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _scenario.Record.Answer = _ =>
        {
            asked.SetResult();
            return new ValueTask<bool>(new TaskCompletionSource<bool>().Task);
        };
        var step = new DPoPProofStep(
            new DPoPOptions { SharedProofRecord = _ => _scenario.Record },
            allowES512: false,
            _scenario.Services,
            new ClockWithoutTimers(_scenario.Clock));
        string token = _scenario.NewToken();
        Task<DPoPProofResult> checking = _scenario.CheckAsync(
            step,
            token,
            _scenario.NewProof(token).SignedBy(_scenario.Caller),
            cancellationToken: request.Token);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        await request.CancelAsync();
        Func<Task> act = () => checking.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>A clock whose timers never end.</summary>
    /// <param name="clock">Gives the time.</param>
    private sealed class ClockWithoutTimers(TimeProvider clock) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            System.CreateTimer(callback, state, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }
}
