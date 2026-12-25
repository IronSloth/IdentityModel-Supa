using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Dpop;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// Unit tests of <see cref="DPoPProofStep"/>. Some of them change <see cref="CryptoProviderFactory.Default"/>, which the
/// whole process shares, so nothing else runs beside this class.
/// </summary>
[CollectionDefinition(nameof(DPoPProofStepTests), DisableParallelization = true)]
[Collection(nameof(DPoPProofStepTests))]
public sealed class DPoPProofStepTests : IDisposable
{
    private const int LargestProof = 8192;

    /// <summary>What each row sends, and how the step must end. Everything that a row does not name is good.</summary>
    private static readonly Dictionary<string, (Func<ProofScenario, SentRequest> Make, DPoPProofOutcome Outcome)> s_refused = new()
    {
        ["a token that names no key"] = (
            scenario => WithGoodProof(scenario, scenario.NewTokenWithoutKey()),
            DPoPProofOutcome.TokenRefused),
        ["a token that names no key before it looks for a proof"] = (
            scenario => new SentRequest(scenario.NewTokenWithoutKey(), StringValues.Empty),
            DPoPProofOutcome.TokenRefused),
        ["a token that names another key than the proof"] = (
            scenario => WithGoodProof(scenario, scenario.NewToken(scenario.NewKey(ECCurve.NamedCurves.nistP384))),
            DPoPProofOutcome.TokenRefused),
        ["no proof"] = (WithProofs(_ => StringValues.Empty), DPoPProofOutcome.ProofRefused),
        ["an empty proof"] = (WithProofs(_ => string.Empty), DPoPProofOutcome.ProofRefused),
        ["two headers with the same good proof"] = (
            WithProofs(proof => new StringValues([proof, proof])),
            DPoPProofOutcome.ProofRefused),
        ["two good proofs in one header"] = (WithProofs(proof => $"{proof}, {proof}"), DPoPProofOutcome.ProofRefused),
        ["a proof with two parts"] = (
            WithProofs(proof => proof[..proof.LastIndexOf('.')]),
            DPoPProofOutcome.ProofRefused),
        ["a proof with five parts"] = (WithProofs(proof => $"{proof}.AAAA.AAAA"), DPoPProofOutcome.ProofRefused),
        ["a proof with padding"] = (WithProofs(proof => $"{proof}="), DPoPProofOutcome.ProofRefused),
        ["a proof with a line break in it"] = (
            WithProofs(proof => proof.Insert(proof.Length / 2, "\n")),
            DPoPProofOutcome.ProofRefused),
        ["a proof with crit"] = (
            WithDraft(proof => proof.WithHeader("crit", new JsonArray("exp"))),
            DPoPProofOutcome.ProofRefused),
        ["a proof with zip"] = (WithDraft(proof => proof.WithHeader("zip", "DEF")), DPoPProofOutcome.ProofRefused),
        ["a proof with typ twice"] = (
            WithTexts((header, claims) => ($$"""{"typ":"dpop+jwt",{{header[1..]}}""", claims)),
            DPoPProofOutcome.ProofRefused),
        ["a proof whose key has a name twice"] = (
            WithTexts((header, claims) => (header.Replace("\"jwk\":{", "\"jwk\":{\"kty\":\"EC\",", StringComparison.Ordinal), claims)),
            DPoPProofOutcome.ProofRefused),
        ["a proof with htm twice"] = (
            WithTexts((header, claims) => (header, $$"""{"htm":"GET",{{claims[1..]}}""")),
            DPoPProofOutcome.ProofRefused),
        ["a proof with claims in a list"] = (
            WithTexts((header, claims) => (header, $"[{claims}]")),
            DPoPProofOutcome.ProofRefused),
        ["a proof with a key that is no point on its curve"] = (
            MakeKeyOffTheCurve,
            DPoPProofOutcome.ProofRefused),
        ["a proof from just over 60 seconds ago"] = (
            scenario => WithGoodProof(scenario, scenario.NewToken()) with
            {
                Later = TimeSpan.FromSeconds(60) + TimeSpan.FromMilliseconds(1),
            },
            DPoPProofOutcome.ProofRefused),
        ["a request without a host"] = (
            scenario => WithGoodProof(scenario, scenario.NewToken()) with { Change = request => request.Host = default },
            DPoPProofOutcome.ProofRefused),
        ["a request with a port that cannot be"] = (
            scenario => WithGoodProof(scenario, scenario.NewToken()) with
            {
                Change = request => request.Host = new HostString("api.test:99999"),
            },
            DPoPProofOutcome.ProofRefused),
    };

    /// <summary>
    /// The value of <c>cnf</c> in each row, made from the thumbprint of the caller's key. Each one holds the right
    /// thumbprint where it can, so only its kind is wrong.
    /// </summary>
    private static readonly Dictionary<string, Func<string, JsonNode?>> s_wrongConfirmations = new()
    {
        ["cnf is null"] = _ => null,
        ["cnf is a number"] = _ => 7,
        ["cnf is the thumbprint"] = thumbprint => thumbprint,
        ["cnf is an object written as text"] = thumbprint => $$"""{"jkt":"{{thumbprint}}"}""",
        ["cnf is a list of one object"] = thumbprint => new JsonArray(new JsonObject { ["jkt"] = thumbprint }),
        ["cnf is a list of two objects"] = thumbprint => new JsonArray(
            new JsonObject { ["jkt"] = thumbprint },
            new JsonObject { ["jkt"] = thumbprint }),
        ["cnf is an empty object"] = _ => new JsonObject(),
        ["jkt has another letter case"] = thumbprint => new JsonObject { ["JKT"] = thumbprint },
        ["jkt is null"] = _ => new JsonObject { ["jkt"] = null },
        ["jkt is empty"] = _ => new JsonObject { ["jkt"] = string.Empty },
        ["jkt is a number"] = _ => new JsonObject { ["jkt"] = 7 },
        ["jkt is a list"] = thumbprint => new JsonObject { ["jkt"] = new JsonArray(thumbprint) },
        ["jkt is an object"] = thumbprint => new JsonObject { ["jkt"] = new JsonObject { ["jkt"] = thumbprint } },
    };

    /// <summary>The JSON text of each kind of value.</summary>
    private static readonly Dictionary<string, string> s_kinds = new()
    {
        ["null"] = "null",
        ["a number"] = "7",
        ["an object"] = """{"a":"b"}""",
        ["a list"] = "[null,7]",
    };

    /// <summary>The members of a proof that are text, and the key, which is an object.</summary>
    private static readonly string[] s_textMembers =
        ["typ", "alg", "jwk", "jwk.kty", "jwk.crv", "jwk.x", "jwk.y", "jti", "htm", "htu", "ath"];

    /// <summary>How the record fails in each row. The request itself is never canceled.</summary>
    private static readonly Dictionary<string, Func<CancellationToken, ValueTask<bool>>> s_recordFailures = new()
    {
        ["throws at once"] = _ => throw new InvalidOperationException("no record"),
        ["throws later"] = async _ =>
        {
            await Task.Yield();
            throw new InvalidOperationException("no record");
        },
        ["cancels its own work"] = _ => ValueTask.FromException<bool>(new TaskCanceledException("no record")),
    };

    private readonly ProofScenario _scenario = new();

    /// <summary>One case per refused request.</summary>
    public static IEnumerable<TheoryDataRow<string>> RefusedRows => Rows("DPoPProofStep: refuses", s_refused.Keys);

    /// <summary>One case per wrong kind of <c>cnf</c> or <c>jkt</c>.</summary>
    public static IEnumerable<TheoryDataRow<string>> ConfirmationRows =>
        Rows("DPoPProofStep: E-4 refuses the token when", s_wrongConfirmations.Keys);

    /// <summary>One case per way in which the record fails.</summary>
    public static IEnumerable<TheoryDataRow<string>> RecordFailureRows =>
        Rows("DPoPProofStep: gives no decision about the proof when the record", s_recordFailures.Keys);

    /// <summary>One case per text member of a proof and kind of value that is no text.</summary>
    public static IEnumerable<TheoryDataRow<string, string>> MemberRows =>
        from member in s_textMembers
        from kind in s_kinds.Keys
        where member != "jwk" || kind != "an object"
        select new TheoryDataRow<string, string>(member, kind)
        {
            TestDisplayName = $"DPoPProofStep: refuses a proof whose {member} is {kind}",
            Label = string.Empty,
        };

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>The package gets every setting that AD-30 states, and none is left to its default.</summary>
    [Theory(DisplayName = "DPoPProofStep: states every setting of the package")]
    [InlineData(false, Label = "without ES512")]
    [InlineData(true, Label = "with ES512")]
    public void Should_StateEverySetting_When_TheStepIsBuilt(bool allowES512)
    {
        DpopValidationOptions settings = _scenario.NewStep(allowES512).PackageSettings;

        var stated = new
        {
            Algorithms = string.Join(' ', settings.AllowedSigningAlgorithms.Order()),
            settings.MaxLifetimeInSeconds,
            settings.ClockSkewInSeconds,
            settings.MaxProofTokenSizeInBytes,
            HasClockOfTheApp = ReferenceEquals(settings.TimeProvider, _scenario.Clock),
            settings.ReplayProtectionHandledExternally,
        };
        stated.Should().Be(new
        {
            Algorithms = allowES512 ? "ES384 ES512" : "ES384",
            MaxLifetimeInSeconds = 1,
            ClockSkewInSeconds = 60,
            MaxProofTokenSizeInBytes = LargestProof,
            HasClockOfTheApp = true,
            ReplayProtectionHandledExternally = true,
        });
    }

    /// <summary>The app must choose exactly one way to remember proofs. The error names the settings.</summary>
    [Theory(DisplayName = "DPoPProofStep: cannot be built with")]
    [InlineData(false, false, Label = "neither a shared record nor one copy")]
    [InlineData(true, true, Label = "both a shared record and one copy")]
    public void Should_ThrowNamingBothSettings_When_TheChoiceIsNotClear(bool hasSharedRecord, bool isOneCopy)
    {
        var options = new DPoPOptions
        {
            SharedProofRecord = hasSharedRecord ? _ => _scenario.Record : null,
            RunsAsOneCopy = isOneCopy,
        };

        Func<DPoPProofStep> act = () => new DPoPProofStep(options, allowES512: false, _scenario.Services, _scenario.Clock);

        act.Should().Throw<ArgumentException>()
            .WithMessage($"*{nameof(DPoPOptions.SharedProofRecord)}*")
            .WithMessage($"*{nameof(DPoPOptions.RunsAsOneCopy)}*");
    }

    /// <summary>A function that gives no record is an error at once, and not with the first request.</summary>
    [Fact(DisplayName = "DPoPProofStep: cannot be built with a shared record that is null")]
    public void Should_ThrowNamingTheSetting_When_TheSharedRecordIsNull()
    {
        // The app's code can break the promise of the type.
        var options = new DPoPOptions { SharedProofRecord = _ => null! };

        Func<DPoPProofStep> act = () => new DPoPProofStep(options, allowES512: false, _scenario.Services, _scenario.Clock);

        act.Should().Throw<ArgumentException>().WithMessage($"*{nameof(DPoPOptions.SharedProofRecord)}*");
    }

    /// <summary>The app's function runs once, before the first request, with the app's services.</summary>
    [Fact(DisplayName = "DPoPProofStep: asks for the shared record once when it is built")]
    public async Task Should_AskForTheRecordOnce_When_SeveralProofsAreChecked()
    {
        List<IServiceProvider> calls = [];
        var options = new DPoPOptions
        {
            SharedProofRecord = services =>
            {
                calls.Add(services);
                return _scenario.Record;
            },
        };

        var step = new DPoPProofStep(options, allowES512: false, _scenario.Services, _scenario.Clock);
        int callsWhenBuilt = calls.Count;
        await _scenario.ShouldAcceptGoodProofAsync(step);
        await _scenario.ShouldAcceptGoodProofAsync(step);

        callsWhenBuilt.Should().Be(1);
        calls.Should().ContainSingle().Which.Should().BeSameAs(_scenario.Services);
        _scenario.Record.Calls.Should().HaveCount(2);
    }

    /// <summary>With one copy, the step remembers proofs itself.</summary>
    [Fact(DisplayName = "DPoPProofStep: remembers proofs itself when the app runs as one copy")]
    public async Task Should_RefuseTheSecondUse_When_TheAppRunsAsOneCopy()
    {
        var step = new DPoPProofStep(
            new DPoPOptions { RunsAsOneCopy = true },
            allowES512: false,
            _scenario.Services,
            _scenario.Clock);
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);

        await _scenario.ShouldAcceptAsync(step, token, proof, "the first use");
        DPoPProofResult second = await _scenario.CheckAsync(step, token, proof);

        ProofScenario.ShouldRefuse(second, DPoPProofOutcome.ProofRefused, token, proof);
    }

    /// <summary>The step cannot be built after the factory that verifies proofs was changed.</summary>
    [Theory(DisplayName = "DPoPProofStep: cannot be built when the shared crypto factory")]
    [InlineData(true, Label = "was replaced")]
    [InlineData(false, Label = "has a custom provider")]
    public void Should_Throw_When_TheCryptoFactoryWasChangedBefore(bool isReplaced)
    {
        using var change = new CryptoFactoryChange(isReplaced ? new OtherFactory() : null);

        Func<DPoPProofStep> act = () => _scenario.NewStep();

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{nameof(CryptoProviderFactory)}*");
    }

    /// <summary>A later change refuses every proof, also a good one, and nothing reaches the record.</summary>
    [Theory(DisplayName = "DPoPProofStep: refuses every proof after the shared crypto factory")]
    [InlineData(true, Label = "was replaced")]
    [InlineData(false, Label = "got a custom provider")]
    public async Task Should_RefuseGoodProofs_When_TheCryptoFactoryIsChangedLater(bool isReplaced)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);
        using var change = new CryptoFactoryChange(isReplaced ? new CryptoProviderFactory() : null);

        DPoPProofResult result = await _scenario.CheckAsync(step, token, proof);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, proof);
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>The first thing that is wrong ends the step, and a refused proof is never recorded.</summary>
    [Theory]
    [MemberData(nameof(RefusedRows))]
    public async Task Should_RefuseAndNotRecord_When_SomethingIsWrong(string row)
    {
        (Func<ProofScenario, SentRequest> make, DPoPProofOutcome outcome) = s_refused[row];
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        SentRequest sent = make(_scenario);
        _scenario.Clock.Now += sent.Later;

        DPoPProofResult result = await _scenario.CheckAsync(step, sent.Token, sent.Proofs, sent.Change);

        ProofScenario.ShouldRefuse(result, outcome, sent.Token, sent.Proofs);
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>A key counts only as text in <c>jkt</c> of one object in <c>cnf</c>.</summary>
    [Theory]
    [MemberData(nameof(ConfirmationRows))]
    public async Task Should_RefuseTheToken_When_TheKeyIsNotNamedInTheRightForm(string row)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        string thumbprint = ProofScenario.ThumbprintOf(ProofScenario.JwkOf(_scenario.Caller));
        SentRequest sent = WithGoodProof(_scenario, _scenario.NewTokenWith(s_wrongConfirmations[row](thumbprint)));

        DPoPProofResult result = await _scenario.CheckAsync(step, sent.Token, sent.Proofs);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.TokenRefused, sent.Token, sent.Proofs);
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>A member that is no text is a normal refusal, and never an exception.</summary>
    [Theory]
    [MemberData(nameof(MemberRows))]
    public async Task Should_Refuse_When_AMemberOfTheProofIsNoText(string member, string kind)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        string token = _scenario.NewToken();
        ProofDraft proof = _scenario.NewProof(token);
        var value = JsonNode.Parse(s_kinds[kind]);
        if (member.StartsWith("jwk.", StringComparison.Ordinal))
        {
            proof.Header["jwk"]![member[4..]] = value; // A new proof always has a jwk.
        }
        else
        {
            (member is "typ" or "alg" or "jwk" ? proof.Header : proof.Claims)[member] = value;
        }

        string signed = proof.SignedBy(_scenario.Caller);
        DPoPProofResult result = await _scenario.CheckAsync(step, token, signed);

        // A key that cannot be read is also not the key that the token names, so both refusals are right for it.
        result.Outcome.Should().BeOneOf(
            DPoPProofOutcome.ProofRefused,
            member.StartsWith("jwk.", StringComparison.Ordinal) ? DPoPProofOutcome.TokenRefused : DPoPProofOutcome.ProofRefused);
        result.Error.Should().NotBeNullOrWhiteSpace();
        _scenario.Record.Calls.Should().ContainSingle("only the control was recorded");
    }

    /// <summary>A proof may be 8,192 characters long and no longer.</summary>
    [Fact(DisplayName = "DPoPProofStep: refuses a proof of more than 8192 bytes")]
    public async Task Should_RefuseTheProof_When_ItIsTooLong()
    {
        DPoPProofStep step = _scenario.NewStep();
        string token = _scenario.NewToken();
        ProofDraft draft = _scenario.NewProof(token).WithClaim("more", string.Empty);
        int room = (LargestProof - draft.SignedBy(_scenario.Caller).Length) / 4 * 3;
        string longest = draft.WithClaim("more", new string('x', room)).SignedBy(_scenario.Caller);
        string tooLong = _scenario.NewProof(token).WithClaim("more", new string('x', room + 3)).SignedBy(_scenario.Caller);

        longest.Length.Should().BeInRange(LargestProof - 3, LargestProof);
        tooLong.Length.Should().BeInRange(LargestProof + 1, LargestProof + 4);
        await _scenario.ShouldAcceptAsync(step, token, longest, "a proof of the greatest length");
        DPoPProofResult result = await _scenario.CheckAsync(step, token, tooLong);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, tooLong);
    }

    /// <summary>The address is the whole path that the caller asked for, encoded as in an address.</summary>
    [Theory(DisplayName = "DPoPProofStep: compares the address with")]
    [InlineData("/v1", "/me", "https://api.test/v1/me", Label = "the path base and the path")]
    [InlineData("", "/a b", "https://api.test/a%20b", Label = "a path with an encoded space")]
    public async Task Should_AcceptTheProof_When_ItNamesTheWholePath(string pathBase, string path, string address)
    {
        DPoPProofStep step = _scenario.NewStep();
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithClaim("htu", address).SignedBy(_scenario.Caller);

        await _scenario.ShouldAcceptAsync(step, token, proof, address, request =>
        {
            request.PathBase = pathBase;
            request.Path = path;
        });
    }

    /// <summary>
    /// The record gets one ID per key and <c>jti</c>, whatever else is in the proof, and holds it for 180 seconds. The ID has
    /// a fixed length and form.
    /// </summary>
    [Fact(DisplayName = "DPoPProofStep: records the key together with the jti for 180 seconds")]
    public async Task Should_RecordTheKeyAndTheId_When_AProofIsGood()
    {
        DPoPProofStep step = _scenario.NewStep();
        ECDsa otherCaller = _scenario.NewKey(ECCurve.NamedCurves.nistP384);
        async Task<string> RecordAsync(ECDsa key, string id)
        {
            string token = _scenario.NewToken(key);
            string proof = _scenario.NewProof(token, key).WithClaim("jti", id).SignedBy(key);
            await _scenario.ShouldAcceptAsync(step, token, proof, id);

            return _scenario.Record.Calls[^1].ProofId;
        }

        string first = await RecordAsync(_scenario.Caller, "a");
        _scenario.Clock.Now += TimeSpan.FromSeconds(5);
        string sameLater = await RecordAsync(_scenario.Caller, "a");
        string otherId = await RecordAsync(_scenario.Caller, "A");
        string otherKey = await RecordAsync(otherCaller, "a");

        sameLater.Should().Be(first);
        new[] { first, otherId, otherKey }.Should().OnlyHaveUniqueItems()
            .And.AllSatisfy(id => id.Should().MatchRegex("^[A-Za-z0-9_-]{43}$"));
        _scenario.Record.Calls.Should().HaveCount(4).And.OnlyContain(call => call.KeepFor == TimeSpan.FromSeconds(180));
    }

    /// <summary>A proof that the record already holds is refused.</summary>
    [Fact(DisplayName = "DPoPProofStep: refuses a proof that the record already holds")]
    public async Task Should_RefuseTheProof_When_TheRecordHoldsIt()
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        _scenario.Record.Answer = _ => ValueTask.FromResult(false);
        SentRequest sent = WithGoodProof(_scenario, _scenario.NewToken());

        DPoPProofResult result = await _scenario.CheckAsync(step, sent.Token, sent.Proofs);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, sent.Token, sent.Proofs);
    }

    /// <summary>A record that fails is not a wrong proof, and the next proof is checked as always.</summary>
    [Theory]
    [MemberData(nameof(RecordFailureRows))]
    public async Task Should_SayTheRecordIsUnavailable_When_ItFails(string row)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        Func<CancellationToken, ValueTask<bool>> working = _scenario.Record.Answer;
        _scenario.Record.Answer = s_recordFailures[row];
        SentRequest sent = WithGoodProof(_scenario, _scenario.NewToken());

        DPoPProofResult result = await _scenario.CheckAsync(step, sent.Token, sent.Proofs);
        _scenario.Record.Answer = working;

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.RecordUnavailable, sent.Token, sent.Proofs);
        await _scenario.ShouldAcceptGoodProofAsync(step);
    }

    /// <summary>A canceled request ends as canceled, and not as a failure of the record. The record learns of it.</summary>
    [Fact(DisplayName = "DPoPProofStep: ends as canceled when the request is canceled")]
    public async Task Should_ThrowOperationCanceled_When_TheRequestIsCanceled()
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        using var request = new CancellationTokenSource();
        CancellationToken ofRecord = default;
        _scenario.Record.Answer = ct =>
        {
            ofRecord = ct;
            request.Cancel();

            return new ValueTask<bool>(new TaskCompletionSource<bool>().Task);
        };
        SentRequest sent = WithGoodProof(_scenario, _scenario.NewToken());

        Func<Task> act = () => _scenario.CheckAsync(step, sent.Token, sent.Proofs, cancellationToken: request.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        ofRecord.IsCancellationRequested.Should().BeTrue("nobody waits for the record any longer");
    }

    private static IEnumerable<TheoryDataRow<string>> Rows(string prefix, IEnumerable<string> rows) =>
        rows.Select(row => new TheoryDataRow<string>(row) { TestDisplayName = $"{prefix} {row}", Label = string.Empty });

    private static SentRequest WithGoodProof(ProofScenario scenario, string token) =>
        new(token, scenario.NewProof(token).SignedBy(scenario.Caller));

    private static Func<ProofScenario, SentRequest> WithProofs(Func<string, StringValues> change) => scenario =>
    {
        string token = scenario.NewToken();

        return new SentRequest(token, change(scenario.NewProof(token).SignedBy(scenario.Caller)));
    };

    private static Func<ProofScenario, SentRequest> WithDraft(Func<ProofDraft, ProofDraft> change) => scenario =>
    {
        string token = scenario.NewToken();

        return new SentRequest(token, change(scenario.NewProof(token)).SignedBy(scenario.Caller));
    };

    private static Func<ProofScenario, SentRequest> WithTexts(
        Func<string, string, (string Header, string Claims)> change) => scenario =>
    {
        string token = scenario.NewToken();
        ProofDraft good = scenario.NewProof(token);
        (string header, string claims) = change(good.Header.ToJsonString(), good.Claims.ToJsonString());

        return new SentRequest(token, ProofDraft.Sign(header, claims, scenario.Caller));
    };

    /// <summary>The token names the same key as the proof, so only the key itself is wrong.</summary>
    private static SentRequest MakeKeyOffTheCurve(ProofScenario scenario)
    {
        JsonObject jwk = ProofScenario.JwkOf(scenario.Caller);
        jwk["y"] = jwk["x"]!.DeepClone(); // The scenario's keys always have both.
        string token = scenario.NewToken(jwk);

        return new SentRequest(token, scenario.NewProof(token).WithHeader("jwk", jwk).SignedBy(scenario.Caller));
    }

    /// <summary>What one row sends.</summary>
    /// <param name="Token">The token.</param>
    /// <param name="Proofs">The <c>DPoP</c> headers.</param>
    private sealed record SentRequest(string Token, StringValues Proofs)
    {
        /// <summary>Changes the request, or null.</summary>
        public Action<HttpRequest>? Change { get; init; }

        /// <summary>How long after the proof was made the request arrives.</summary>
        public TimeSpan Later { get; init; }
    }

    /// <summary>A factory that works like the original one.</summary>
    private sealed class OtherFactory : CryptoProviderFactory;

    /// <summary>A provider that offers nothing, so every algorithm still works as before.</summary>
    private sealed class EmptyProvider : ICryptoProvider
    {
        public bool IsSupportedAlgorithm(string algorithm, params object[] args) => false;

        public object Create(string algorithm, params object[] args) => throw new NotSupportedException();

        public void Release(object cryptoInstance)
        {
            // It never made anything.
        }
    }

    /// <summary>Changes the factory that the whole process shares, and puts the original back at the end.</summary>
    private sealed class CryptoFactoryChange : IDisposable
    {
        private readonly CryptoProviderFactory _original = CryptoProviderFactory.Default;
        private readonly ICryptoProvider? _originalProvider = CryptoProviderFactory.Default.CustomCryptoProvider;

        /// <summary>Sets another factory, or gives the original one a custom provider.</summary>
        /// <param name="replacement">The other factory, or null for the custom provider.</param>
        public CryptoFactoryChange(CryptoProviderFactory? replacement)
        {
            if (replacement is null)
            {
                _original.CustomCryptoProvider = new EmptyProvider();
            }
            else
            {
                CryptoProviderFactory.Default = replacement;
            }
        }

        public void Dispose()
        {
            CryptoProviderFactory.Default = _original;
            _original.CustomCryptoProvider = _originalProvider;
        }
    }
}
