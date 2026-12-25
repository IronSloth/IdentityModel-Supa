using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests which version of a key signs when the key changes in OpenBao, and when several callers use the key at once. The
/// <c>kid</c> of a token must always name the version that signed it.
/// </summary>
public class OpenBaoVersionTests
{
    private static readonly TimeSpan s_longWait = TimeSpan.FromSeconds(30);

    /// <summary>Callers that come together share one read. A caller that gives up does not end it for the others.</summary>
    [Fact(DisplayName = "OpenBao version: reads the key once for callers that come together")]
    public async Task Should_ReadOnce_When_CallersComeTogether()
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        using var givesUp = new CancellationTokenSource();
        var gate = new Gate(HttpMethod.Get);
        openBao.OnAnswer = gate.HoldAsync;

        Task<string> canceled = MakeTokenAsync(key, givesUp.Token);
        Task<string> first = MakeTokenAsync(key);
        Task<string> second = MakeTokenAsync(key);
        await gate.WaitUntilReachedAsync();
        await givesUp.CancelAsync();
        Func<Task> act = () => canceled.WaitAsync(s_longWait, TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<OperationCanceledException>();
        gate.Open();

        ShouldBeSignedBy(openBao, await first, 1);
        ShouldBeSignedBy(openBao, await second, 1);
        openBao.Reads.Should().Be(1);
    }

    /// <summary>A caller can also give up while the key is read again after a refusal.</summary>
    [Fact(DisplayName = "OpenBao version: ends for a caller that cancels during the second read")]
    public async Task Should_ThrowOperationCanceled_When_TheCallerCancelsDuringTheSecondRead()
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        await MakeTokenAsync(key);
        openBao.FirstSigningVersion = 2;
        using var cancellation = new CancellationTokenSource();
        var gate = new Gate(HttpMethod.Get);
        openBao.OnAnswer = gate.HoldAsync;

        Task<string> making = MakeTokenAsync(key, cancellation.Token);
        await gate.WaitUntilReachedAsync();
        await cancellation.CancelAsync();

        Func<Task> act = () => making.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<OperationCanceledException>();
        gate.Open();
    }

    /// <summary>A failed read is not kept. The next caller reads again.</summary>
    [Fact(DisplayName = "OpenBao version: reads the key again after a read that failed")]
    public async Task Should_ReadAgain_When_TheReadFailed()
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        openBao.OnAnswer = (_, _, _) => throw new HttpRequestException("There is no server.");
        Func<Task> act = () => MakeTokenAsync(key);
        await act.Should().ThrowAsync<InvalidOperationException>();

        openBao.OnAnswer = null;

        ShouldBeSignedBy(openBao, await MakeTokenAsync(key), 1);
    }

    /// <summary>While version 1 signs for one caller, another one learns about version 2. Both tokens are right.</summary>
    [Fact(DisplayName = "OpenBao version: keeps the kid of a signature that is on its way when a new version comes")]
    public async Task Should_NameTheVersionThatSigned_When_TheKeyRotatesMeanwhile()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        var gate = new Gate(HttpMethod.Post);
        openBao.OnAnswer = gate.HoldAsync;
        Task<string> early = MakeTokenAsync(key);
        await gate.WaitUntilReachedAsync();

        openBao.OnAnswer = null;
        openBao.LatestVersion = 2;
        await key.ExportPublicJwkAsync(ct);
        string late = await MakeTokenAsync(key);
        gate.Open();

        ShouldBeSignedBy(openBao, await early, 1);
        ShouldBeSignedBy(openBao, late, 2);
    }

    /// <summary>
    /// When OpenBao refuses the kept version, every caller gets a token that the new version signed and that names it. They
    /// share the second read.
    /// </summary>
    [Theory(DisplayName = "OpenBao version: writes the kid again for all callers after a refusal with status")]
    [InlineData(HttpStatusCode.InternalServerError, Label = "500")]
    [InlineData(HttpStatusCode.BadRequest, Label = "400")]
    public async Task Should_NameTheNewVersion_When_OpenBaoRefusesTheKeptOne(HttpStatusCode refusal)
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        ShouldBeSignedBy(openBao, await MakeTokenAsync(key), 1);
        openBao.LatestVersion = 2;
        openBao.FirstSigningVersion = 2;
        openBao.Refusal = refusal;

        string[] tokens = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => MakeTokenAsync(key))));

        tokens.Should().AllSatisfy(token => ShouldBeSignedBy(openBao, token, 2));
        openBao.Reads.Should().Be(2);
    }

    /// <summary>The key can be another one after the second read, so the app's choices are checked again.</summary>
    [Fact(DisplayName = "OpenBao version: checks the choices of the app again after a refusal")]
    public async Task Should_NameTheChoice_When_TheKeyIsAnotherOneAfterTheRefusal()
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        await MakeTokenAsync(key);
        openBao.ReplaceKey(SigningAlgorithms.ES512);
        openBao.LatestVersion = 2;
        openBao.FirstSigningVersion = 2;

        Func<Task> act = () => MakeTokenAsync(key);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*{nameof(TokenCreatorOptions.AllowES512)}*");
        openBao.Signs.Should().Be(2, "one request made the first token, and one was refused");
    }

    /// <summary>The 5 minutes start when the read starts, because the key can change right after OpenBao wrote its answer.</summary>
    [Fact(DisplayName = "OpenBao version: counts the 5 minutes from the start of the read")]
    public async Task Should_ReadAgain_When_FiveMinutesPassedSinceTheReadStarted()
    {
        using var openBao = new VersionedOpenBao();
        var clock = new FakeTimeProvider(TestClock.s_noon);
        using var key = new OpenBaoSigningKey(openBao.NewOptions(), clock);
        var gate = new Gate(HttpMethod.Get);
        openBao.OnAnswer = gate.HoldAsync;
        Task<string> first = MakeTokenAsync(key);
        await gate.WaitUntilReachedAsync();
        clock.Advance(TimeSpan.FromSeconds(9));
        gate.Open();
        await first;

        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(10));
        await MakeTokenAsync(key);
        openBao.Reads.Should().Be(1);
        clock.Advance(TimeSpan.FromSeconds(1));
        await MakeTokenAsync(key);

        openBao.Reads.Should().Be(2);
    }

    /// <summary>An answer that comes late does not take the place of what a later read gave.</summary>
    [Fact(DisplayName = "OpenBao version: keeps the newer version when an older answer comes late")]
    public async Task Should_KeepTheNewerVersion_When_AnOlderAnswerComesLate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var openBao = new VersionedOpenBao();
        var clock = new FakeTimeProvider(TestClock.s_noon);
        using var key = new OpenBaoSigningKey(openBao.NewOptions(), clock);
        var gate = new Gate(HttpMethod.Get);
        openBao.OnAnswer = gate.HoldAsync;
        Task<string> older = key.ExportPublicJwkAsync(ct).AsTask();
        await gate.WaitUntilReachedAsync();

        openBao.OnAnswer = null;
        openBao.LatestVersion = 2;
        clock.Advance(TimeSpan.FromSeconds(1));
        await key.ExportPublicJwkAsync(ct);
        gate.Open();
        await older;

        key.KeyId.Should().Be(openBao.KeyIdOf(2));
        ShouldBeSignedBy(openBao, await MakeTokenAsync(key), 2);
    }

    /// <summary>The app's function can be slow, so it does not run on the thread that calls the library.</summary>
    [Fact(DisplayName = "OpenBao version: does not run the app's function before the call returns")]
    public async Task Should_ReturnAtOnce_When_TheFunctionOfTheAppBlocks()
    {
        using var openBao = new VersionedOpenBao();
        using var isReturned = new ManualResetEventSlim();
        bool wasReturned = false;
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = _ =>
        {
            wasReturned = isReturned.Wait(TimeSpan.FromSeconds(5), CancellationToken.None);
            return ValueTask.FromResult(VersionedOpenBao.Credential);
        };
        using var key = new OpenBaoSigningKey(options);

        Task<string> making = MakeTokenAsync(key);
        isReturned.Set();
        await making;

        wasReturned.Should().BeTrue();
    }

    /// <summary>A key set needs an ID for each key, so one key of OpenBao cannot be in it twice.</summary>
    [Fact(DisplayName = "OpenBao version: refuses a key set with the same key twice")]
    public async Task Should_NameTheKeyId_When_AKeyIsInTheSetTwice()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var openBao = new VersionedOpenBao { LatestVersion = 2 };
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        string once = await TokenKey.ExportPublicKeySetAsync([key], ct);
        JsonNode.Parse(once)?["keys"]?.AsArray().Select(jwk => (string?)jwk?["kid"])
            .Should().BeEquivalentTo([openBao.KeyIdOf(1), openBao.KeyIdOf(2)]);

        Func<Task> act = async () => await TokenKey.ExportPublicKeySetAsync([key, key], ct);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*{openBao.KeyIdOf(1)}*");
    }

    private static void ShouldBeSignedBy(VersionedOpenBao openBao, string token, int version) =>
        VersionedOpenBao.Read(token).Should().Be((openBao.KeyIdOf(version), version));

    private static Task<string> MakeTokenAsync(OpenBaoSigningKey key, CancellationToken? ct = null) =>
        new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key }).CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience },
            ct ?? TestContext.Current.CancellationToken);

    /// <summary>Holds back the answers to one kind of request until the test opens it.</summary>
    /// <param name="method">The method of the requests.</param>
    private sealed class Gate(HttpMethod method)
    {
        private readonly TaskCompletionSource _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Waits at the gate. It takes its place in <see cref="VersionedOpenBao.OnAnswer"/>.</summary>
        internal async Task<HttpResponseMessage> HoldAsync(
            HttpRequestMessage request,
            HttpResponseMessage answer,
            CancellationToken ct)
        {
            if (request.Method == method)
            {
                _reached.TrySetResult();
                await _opened.Task.WaitAsync(ct);
            }

            return answer;
        }

        /// <summary>Waits until a request is at the gate.</summary>
        internal Task WaitUntilReachedAsync() => _reached.Task.WaitAsync(s_longWait, TestContext.Current.CancellationToken);

        /// <summary>Lets every answer through.</summary>
        internal void Open() => _opened.SetResult();
    }
}
