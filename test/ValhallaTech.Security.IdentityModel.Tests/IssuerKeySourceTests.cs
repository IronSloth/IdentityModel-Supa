using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="IssuerKeySource"/>: when it reads, what it keeps, and how it measures ages.</summary>
public class IssuerKeySourceTests
{
    /// <summary>Ends a test that would otherwise wait forever. No test needs this time.</summary>
    private static readonly TimeSpan s_longestWait = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan s_second = TimeSpan.FromSeconds(1);

    private static readonly Dictionary<string, Func<string, JsonObject>> s_keyKinds = new()
    {
        ["an EC key"] = TestKeys.NewPublic,
        ["an RSA key"] = NewPublicRsa,
        ["an ML-DSA key"] = NewPublicMLDsa,
    };

    /// <summary>
    /// How far the date and the timer move, with the issuer down, until one more second makes the keys 60 minutes old.
    /// </summary>
    private static readonly Dictionary<string, (TimeSpan Date, TimeSpan Timer, bool TimerRuns)> s_clocks = new()
    {
        ["both parts of the clock move"] = (new TimeSpan(0, 59, 59), new TimeSpan(0, 59, 59), true),
        ["the date is set back an hour"] = (TimeSpan.FromHours(-1), new TimeSpan(0, 59, 59), true),
        ["the date stands still"] = (TimeSpan.Zero, new TimeSpan(0, 59, 59), true),
        ["the timer stands still"] = (new TimeSpan(0, 59, 59), TimeSpan.Zero, false),
    };

    private static readonly Dictionary<string, Func<Task<IReadOnlyDictionary<string, IssuerKey>?>>> s_failures = new()
    {
        ["gives nothing"] = () => Task.FromResult<IReadOnlyDictionary<string, IssuerKey>?>(null),
        ["throws at once"] = () => throw new InvalidOperationException("The read fails."),
        ["throws later"] = async () =>
        {
            await Task.Yield();
            throw new InvalidOperationException("The read fails.");
        },
        ["is canceled"] = () =>
            Task.FromCanceled<IReadOnlyDictionary<string, IssuerKey>?>(new CancellationToken(canceled: true)),
    };

    private readonly SplitClock _clock = new();
    private readonly IssuerKeySource _source;
    private Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> _read = () => Publish();
    private int _reads;

    /// <summary>Makes a source that reads what the test sets.</summary>
    public IssuerKeySourceTests() => _source = new IssuerKeySource(
        () =>
        {
            _reads++;
            return _read();
        },
        key => new TokenValidationParameters { IssuerSigningKey = key.Key },
        _clock);

    /// <summary>One case for each kind of key.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeyKinds => TestRows.Named(s_keyKinds.Keys);

    /// <summary>One case for each way in which the clock moves.</summary>
    public static IEnumerable<TheoryDataRow<string>> Clocks => TestRows.Named(s_clocks.Keys);

    /// <summary>One case for each way in which a read fails.</summary>
    public static IEnumerable<TheoryDataRow<string>> Failures => TestRows.Named(s_failures.Keys);

    /// <summary>The read starts at 30 minutes and not before. Requests go on with the old keys while it runs.</summary>
    [Fact(DisplayName = "Key refresh: starts one read at 30 minutes and does not wait for it")]
    public async Task Should_ReadInTheBackground_When_KeysAreThirtyMinutesOld()
    {
        JsonObject k1 = TestKeys.NewPublic("k1");
        _read = () => Publish(k1);
        (await FindAsync("k1")).Key.Should().NotBeNull();
        var answer = new TaskCompletionSource<IReadOnlyDictionary<string, IssuerKey>?>();
        _read = () => answer.Task;

        _clock.Move(TimeSpan.FromMinutes(30) - s_second);
        (await FindAsync("k1")).Key.Should().NotBeNull();
        _reads.Should().Be(1, "the keys are 29:59 old");

        _clock.Move(s_second);
        for (int request = 0; request < 2; request++)
        {
            Task<IssuerKeyLookup> find = FindAsync("k1");
            find.IsCompleted.Should().BeTrue("the old keys still count");
            (await find).Key.Should().NotBeNull();
            _reads.Should().Be(2, "one read starts when the keys are 30:00 old");
        }

        // A key ID that is not known yet waits for the read.
        Task<IssuerKeyLookup> newKey = FindAsync("k2");
        answer.SetResult(await Publish(k1, TestKeys.NewPublic("k2")));
        (await newKey).Key.Should().NotBeNull("the background read found it");
        _reads.Should().Be(2);
    }

    /// <summary>A key that is still published keeps its object, so nothing that belongs to it is made again.</summary>
    [Theory(DisplayName = "Key refresh: keeps the object of an unchanged key for")]
    [MemberData(nameof(KeyKinds))]
    public async Task Should_KeepTheObject_When_TheKeyIsUnchanged(string kind)
    {
        SkipWithoutMLDsa(kind);
        JsonObject k1 = s_keyKinds[kind]("k1");
        _read = () => Publish(k1);
        IssuerKeySettings? before = (await FindAsync("k1")).Key;

        _clock.Move(TimeSpan.FromMinutes(60));
        IssuerKeySettings? after = (await FindAsync("k1")).Key;

        _reads.Should().Be(2);
        after.Should().NotBeNull().And.BeSameAs(before);
    }

    /// <summary>The issuer publishes another key under the same ID. Only the new one counts then.</summary>
    [Theory(DisplayName = "Key refresh: replaces a key that changed under the same ID for")]
    [MemberData(nameof(KeyKinds))]
    public async Task Should_UseTheNewKey_When_TheKeyChangesUnderItsId(string kind)
    {
        SkipWithoutMLDsa(kind);
        _read = () => Publish(s_keyKinds[kind]("k1"));
        IssuerKeySettings? before = (await FindAsync("k1")).Key;
        IReadOnlyDictionary<string, IssuerKey>? changed = await Publish(s_keyKinds[kind]("k1"));
        _read = () => Task.FromResult(changed);

        _clock.Move(TimeSpan.FromMinutes(60));
        IssuerKeySettings? after = (await FindAsync("k1")).Key;

        before.Should().NotBeNull();
        after?.Parameters.IssuerSigningKey.Should().BeSameAs(changed?["k1"].Key);
    }

    /// <summary>The longer of the two ages counts, so the keys never count for more than 60 minutes.</summary>
    [Theory(DisplayName = "Key age: ends the trust at 60 minutes when")]
    [MemberData(nameof(Clocks))]
    public async Task Should_StopTrustingTheKeys_When_EitherAgeIsSixtyMinutes(string clock)
    {
        (TimeSpan date, TimeSpan timer, bool timerRuns) = s_clocks[clock];
        JsonObject k1 = TestKeys.NewPublic("k1");
        _read = () => Publish(k1);
        await FindAsync("k1");
        _read = s_failures["gives nothing"];

        _clock.Move(date, timer);
        IssuerKeyLookup before = await FindAsync("k1");
        _clock.Move(timerRuns ? TimeSpan.Zero : s_second, timerRuns ? s_second : TimeSpan.Zero);
        IssuerKeyLookup after = await FindAsync("k1");

        before.Key.Should().NotBeNull("the keys are 59:59 old");
        after.Key.Should().BeNull("the keys are 60:00 old");
    }

    /// <summary>A date that is corrected by a little changes nothing: the keys still count, and no read starts.</summary>
    [Fact(DisplayName = "Key age: a small step back of the date refuses nothing and reads nothing")]
    public async Task Should_KeepTheKeys_When_TheDateMovesBackALittle()
    {
        _read = () => Publish(TestKeys.NewPublic("k1"));
        await FindAsync("k1");

        _clock.Move(-s_second, TimeSpan.Zero);
        IssuerKeyLookup lookup = await FindAsync("k1");

        lookup.Key.Should().NotBeNull();
        _reads.Should().Be(1);
    }

    /// <summary>The 5 minutes between two reads are measured in the same way as the age of the keys.</summary>
    [Fact(DisplayName = "Key age: reads again after 5 minutes when the date was set back")]
    public async Task Should_ReadAgain_When_FiveMinutesHavePassedOnTheTimer()
    {
        _read = () => Publish(TestKeys.NewPublic("k1"));
        await FindAsync("k1");
        _read = () => Publish(TestKeys.NewPublic("k2"));

        _clock.Move(TimeSpan.FromHours(-1), TimeSpan.FromMinutes(5) - s_second);
        IssuerKeyLookup early = await FindAsync("k2");
        _clock.Move(TimeSpan.Zero, s_second);
        IssuerKeyLookup inTime = await FindAsync("k2");

        early.Key.Should().BeNull("the last read started 4:59 ago");
        inTime.Key.Should().NotBeNull("the last read started 5:00 ago");
        _reads.Should().Be(2);
    }

    /// <summary>The date jumps 5 minutes while a read runs. The next request waits for the same read.</summary>
    [Fact(DisplayName = "Key refresh: runs one read at a time when the date jumps")]
    public async Task Should_WaitForTheSameRead_When_TheDateJumpsDuringIt()
    {
        var answer = new TaskCompletionSource<IReadOnlyDictionary<string, IssuerKey>?>();
        _read = () => answer.Task;

        Task<IssuerKeyLookup> first = FindAsync("k1");
        _clock.Move(TimeSpan.FromMinutes(5), TimeSpan.Zero);
        Task<IssuerKeyLookup> second = FindAsync("k1");
        answer.SetResult(await Publish(TestKeys.NewPublic("k1")));

        (await first).Key.Should().NotBeNull();
        (await second).Key.Should().NotBeNull();
        _reads.Should().Be(1);
    }

    /// <summary>A failed read is never an exception, and it does not stop the next read.</summary>
    [Theory(DisplayName = "Key refresh: goes on after a read that")]
    [MemberData(nameof(Failures))]
    public async Task Should_ReadAgain_When_AReadFails(string failure)
    {
        _read = s_failures[failure];
        IssuerKeyLookup failed = await FindAsync("k1");
        _read = () => Publish(TestKeys.NewPublic("k1"));
        _clock.Move(TimeSpan.FromMinutes(5));
        IssuerKeyLookup read = await FindAsync("k1");

        failed.Key.Should().BeNull();
        failed.HasLastReadFailed.Should().BeTrue();
        read.Key.Should().NotBeNull();
        read.HasLastReadFailed.Should().BeFalse();
        read.ReadNumber.Should().BeGreaterThan(failed.ReadNumber);
    }

    /// <summary>
    /// What flows with a request, such as its services, does not flow into a read. The read can last longer than the request.
    /// </summary>
    [Fact(DisplayName = "Key refresh: keeps nothing of the request that starts the read")]
    public async Task Should_KeepNothingOfTheRequest_When_ItStartsARead()
    {
        var ofTheRequest = new AsyncLocal<string?> { Value = "services" };
        var gate = new TaskCompletionSource();
        string? seen = "not run";
        _read = async () =>
        {
            await gate.Task;
            seen = ofTheRequest.Value;
            return await Publish(TestKeys.NewPublic("k1"));
        };

        Task<IssuerKeyLookup> find = FindAsync("k1");
        string? after = ofTheRequest.Value;
        ofTheRequest.Value = null;
        gate.SetResult();
        await find;

        seen.Should().BeNull();
        after.Should().Be("services", "the request itself goes on with its own");
    }

    private static JsonObject NewPublicRsa(string keyId)
    {
        using var key = RSA.Create(3072);
        RSAParameters parameters = key.ExportParameters(includePrivateParameters: false);
        return new JsonObject
        {
            ["kty"] = "RSA",
            ["n"] = TestKeys.Encode(parameters.Modulus),
            ["e"] = TestKeys.Encode(parameters.Exponent),
            ["kid"] = keyId,
        };
    }

    private static JsonObject NewPublicMLDsa(string keyId) =>
        TestKeys.Random("AKP", keyId, "ML-DSA-65", ("pub", MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes));

    private static void SkipWithoutMLDsa(string kind) =>
        Assert.SkipUnless(kind != "an ML-DSA key" || MLDsa.IsSupported, "This system has no ML-DSA.");

    /// <summary>Reads a key set as an issuer's one is read, with new objects each time.</summary>
    private static Task<IReadOnlyDictionary<string, IssuerKey>?> Publish(params JsonObject[] keys)
    {
        var keySet = new JsonObject { ["keys"] = new JsonArray([.. keys.Select(key => key.DeepClone())]) };
        HashSet<string> algorithms = ["ES384", "ML-DSA-65", "RS256"];
        bool isKeySet = JwkReader.TryReadPublished(
            keySet.ToJsonString(),
            algorithms,
            out IReadOnlyDictionary<string, IssuerKey> read);
        return Task.FromResult(isKeySet ? read : null);
    }

    private Task<IssuerKeyLookup> FindAsync(string keyId) =>
        _source.FindAsync(keyId, TestContext.Current.CancellationToken).AsTask()
            .WaitAsync(s_longestWait, TestContext.Current.CancellationToken);
}
