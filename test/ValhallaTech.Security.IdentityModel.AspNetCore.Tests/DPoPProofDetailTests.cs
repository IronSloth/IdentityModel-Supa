using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="DPoPProofStep"/> for unusual values, the ID of a proof, and a record that fails.</summary>
public sealed class DPoPProofDetailTests : IDisposable
{
    /// <summary>The JSON text of <c>iat</c> in each row, made from the time now.</summary>
    private static readonly Dictionary<string, Func<long, string>> s_wrongTimes = new()
    {
        ["has a fraction"] = now => $"{now}.25",
        ["is 60 and a half seconds ago"] = now => $"{now - 61}.5",
        ["is 60 and a half seconds ahead"] = now => $"{now + 60}.5",
        ["is written with an exponent"] = now => $"{now}e0",
        ["is too large for a time"] = _ => "9223372036854775807",
        ["is too large for a whole number"] = _ => "1e400",
    };

    private readonly ProofScenario _scenario = new();

    /// <summary>One case per wrong <c>iat</c>.</summary>
    public static IEnumerable<TheoryDataRow<string>> TimeRows => s_wrongTimes.Keys.Select(row => new TheoryDataRow<string>(row)
    {
        TestDisplayName = $"DPoPProofStep: refuses a proof whose iat {row}",
        Label = string.Empty,
    });

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>A time counts only as a whole number of seconds, so the limits hold exactly.</summary>
    [Theory]
    [MemberData(nameof(TimeRows))]
    public async Task Should_RefuseTheProof_When_TheTimeIsNotAWholeNumber(string row)
    {
        string token = _scenario.NewToken();
        long now = _scenario.Clock.Now.ToUnixTimeSeconds();

        await ShouldRefuseAsync(
            token,
            SignChanged(token, $"\"iat\":{now}", $"\"iat\":{s_wrongTimes[row](now)}"),
            DPoPProofOutcome.ProofRefused);
    }

    /// <summary>Half of a surrogate pair is no text, so it cannot stand for a proof.</summary>
    [Fact(DisplayName = "DPoPProofStep: refuses a proof whose jti has half of a surrogate pair")]
    public async Task Should_RefuseTheProof_When_TheIdIsNoText()
    {
        string token = _scenario.NewToken();

        await ShouldRefuseAsync(
            token,
            SignChanged(token, "\"jti\":\"", "\"jti\":\"\\ud800"),
            DPoPProofOutcome.ProofRefused);
    }

    /// <summary>The DPoP package names some values of a proof in its messages, so the result does not repeat those.</summary>
    [Fact(DisplayName = "DPoPProofStep: repeats no value of a refused proof")]
    public async Task Should_LeaveTheValueOut_When_TheAlgorithmIsRefused()
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithHeader("alg", "the-value").SignedBy(_scenario.Caller);

        DPoPProofResult result = await _scenario.CheckAsync(_scenario.NewStep(), token, proof);

        result.Outcome.Should().Be(DPoPProofOutcome.ProofRefused);
        result.Error.Should().NotBeNullOrWhiteSpace().And.NotContain("the-value");
    }

    /// <summary>A space names no key.</summary>
    [Fact(DisplayName = "DPoPProofStep: refuses the token when jkt is a space")]
    public async Task Should_RefuseTheToken_When_TheThumbprintIsBlank()
    {
        string token = _scenario.NewTokenWith(new JsonObject { ["jkt"] = " " });

        await ShouldRefuseAsync(token, _scenario.NewProof(token).SignedBy(_scenario.Caller), DPoPProofOutcome.TokenRefused);
    }

    /// <summary>
    /// Copies of an API with different versions of the package can share a record, so the ID of a proof stays the same.
    /// </summary>
    [Fact(DisplayName = "DPoPProofStep: makes the ID of a proof from the thumbprint and the jti with a dot between them")]
    public async Task Should_HashTheThumbprintAndTheId_When_AProofIsRecorded()
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithClaim("jti", "a.b é").SignedBy(_scenario.Caller);

        await _scenario.ShouldAcceptAsync(_scenario.NewStep(), token, proof, "a good proof");

        string content = $"{ProofScenario.ThumbprintOf(ProofScenario.JwkOf(_scenario.Caller))}.a.b é";
        _scenario.Record.Calls.Should().ContainSingle()
            .Which.ProofId.Should().Be(Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(content))));
    }

    /// <summary>The app's exception can say anything, so the result names only its type.</summary>
    [Fact(DisplayName = "DPoPProofStep: gives the type of the record's exception and not its message")]
    public async Task Should_LeaveTheMessageOut_When_TheRecordThrows()
    {
        _scenario.Record.Answer = _ => throw new InvalidOperationException("the-message");

        DPoPProofResult result = await CheckGoodProofAsync(TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DPoPProofOutcome.RecordUnavailable);
        result.Error.Should().Contain(nameof(InvalidOperationException)).And.NotContain("the-message");
    }

    /// <summary>Many stores throw an error of their own when they are canceled. The request still ends as canceled.</summary>
    [Fact(DisplayName = "DPoPProofStep: ends as canceled when the record answers the cancellation with its own error")]
    public async Task Should_ThrowOperationCanceled_When_TheCanceledRecordThrowsAnotherError()
    {
        using var request = new CancellationTokenSource();
        _scenario.Record.Answer = _ =>
        {
            request.Cancel();
            throw new InvalidOperationException("no record");
        };

        Func<Task> act = () => CheckGoodProofAsync(request.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>The time limit of the record runs on the app's clock, as every other time does.</summary>
    [Fact(DisplayName = "DPoPProofStep: gives the record 2 seconds on the app's clock")]
    public async Task Should_StopWaiting_When_TheClockOfTheAppSaysSo()
    {
        var clock = new EarlyClock(_scenario.Clock);
        _scenario.Record.Answer = _ => new ValueTask<bool>(new TaskCompletionSource<bool>().Task);
        var step = new DPoPProofStep(
            new DPoPOptions { SharedProofRecord = _ => _scenario.Record },
            allowES512: false,
            _scenario.Services,
            clock);
        string token = _scenario.NewToken();

        DPoPProofResult result = await _scenario.CheckAsync(
            step,
            token,
            _scenario.NewProof(token).SignedBy(_scenario.Caller));

        result.Outcome.Should().Be(DPoPProofOutcome.RecordUnavailable);
        clock.Limits.Should().Equal(TimeSpan.FromSeconds(2));
    }

    private async Task<DPoPProofResult> CheckGoodProofAsync(CancellationToken cancellationToken)
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);

        return await _scenario.CheckAsync(_scenario.NewStep(), token, proof, cancellationToken: cancellationToken);
    }

    /// <summary>Asserts a refusal, after a control that shows that the step works.</summary>
    private async Task ShouldRefuseAsync(string token, string proof, DPoPProofOutcome outcome)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);

        DPoPProofResult result = await _scenario.CheckAsync(step, token, proof);

        ProofScenario.ShouldRefuse(result, outcome, token, proof);
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>Signs a good proof after one change in the text of its claims.</summary>
    private string SignChanged(string token, string from, string to)
    {
        ProofDraft good = _scenario.NewProof(token);
        string claims = good.Claims.ToJsonString();
        claims.Should().Contain(from);

        return ProofDraft.Sign(good.Header.ToJsonString(), claims.Replace(from, to, StringComparison.Ordinal), _scenario.Caller);
    }

    /// <summary>A clock whose timers end at once. It notes how long each one was meant to run.</summary>
    /// <param name="clock">Gives the time.</param>
    private sealed class EarlyClock(TimeProvider clock) : TimeProvider
    {
        public List<TimeSpan> Limits { get; } = [];

        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Limits.Add(dueTime);

            return System.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
    }
}
