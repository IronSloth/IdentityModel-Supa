using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests one request to OpenBao: which answers count, how long it may take, and what the library does with the app's
/// credential. Every test starts from <see cref="VersionedOpenBao"/>, whose answers make a token.
/// </summary>
public class OpenBaoRequestTests
{
    /// <summary>Credentials that a header cannot hold as they are.</summary>
    private static readonly Dictionary<string, string> s_wrongCredentials = new()
    {
        ["a line break at the end"] = $"{VersionedOpenBao.Credential}\n",
        ["a space in it"] = "s.TheOne Credential",
        ["a letter outside ASCII"] = "s.TheOneCredentiäl",
        ["a control character"] = "s.TheOneCredential\u007f",
    };

    /// <summary>Changes that make a good answer count no longer.</summary>
    private static readonly Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage, Task<HttpResponseMessage>>>
        s_wrongAnswers = new()
        {
            ["has the status 202"] = (_, answer) => WithStatus(answer, HttpStatusCode.Accepted),
            ["has the status 403"] = (_, answer) => WithStatus(answer, HttpStatusCode.Forbidden),
            ["has the status 503"] = (_, answer) => WithStatus(answer, HttpStatusCode.ServiceUnavailable),
            ["is larger than 1 MB"] = async (_, answer) =>
            {
                string text = await answer.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
                answer.Content = new StringContent(text + new string(' ', 1024 * 1024));
                return answer;
            },
            ["comes from another address"] = (request, answer) =>
            {
                answer.RequestMessage = new HttpRequestMessage(request.Method, "https://openbao.test:8200/moved");
                return Task.FromResult(answer);
            },
            ["is an error of a handler that quotes the request"] = (request, _) =>
                throw new HttpRequestException(string.Join(' ', request.Headers.GetValues("X-Vault-Token"))),
        };

    /// <summary>One row for each wrong credential.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongCredentials => TestRows.Named(s_wrongCredentials.Keys);

    /// <summary>One row for each wrong answer.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongAnswers => TestRows.Named(s_wrongAnswers.Keys);

    /// <summary>One row for each thing that the library waits for.</summary>
    public static IEnumerable<TheoryDataRow<string>> Waits => TestRows.Named(["the credential", "the key", "the signature"]);

    /// <summary>A credential that a header cannot hold gives a clear error without it, and nothing is sent.</summary>
    [Theory(DisplayName = "OpenBao request: does not send a credential with")]
    [MemberData(nameof(WrongCredentials))]
    public async Task Should_SendNothing_When_AHeaderCannotHoldTheCredential(string name)
    {
        using var openBao = new VersionedOpenBao();
        string credential = VersionedOpenBao.Credential;
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = _ => ValueTask.FromResult(credential);
        using var key = new OpenBaoSigningKey(options);
        (await MakeTokenAsync(key)).Should().NotBeEmpty();
        openBao.Requests.Clear();

        credential = s_wrongCredentials[name];

        InvalidOperationException error = await ShouldFailAsync(() => MakeTokenAsync(key));
        error.ToString().Should().NotContain(credential).And.NotContain(credential.Trim());
        openBao.Requests.Should().BeEmpty();
    }

    /// <summary>An error of the app's function can hold anything, so the library's error names only its type.</summary>
    [Fact(DisplayName = "OpenBao request: does not repeat what an error of the app's function says")]
    public async Task Should_NameOnlyTheType_When_TheFunctionOfTheAppFails()
    {
        using var openBao = new VersionedOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = _ => throw new IOException($"The file holds {VersionedOpenBao.Credential}.");
        using var key = new OpenBaoSigningKey(options);

        InvalidOperationException error = await ShouldFailAsync(() => MakeTokenAsync(key));

        error.Message.Should().Contain(nameof(IOException));
        openBao.Requests.Should().BeEmpty();
    }

    /// <summary>The library keeps no credential, so each request has the one that the app gives at that time.</summary>
    [Fact(DisplayName = "OpenBao request: asks the app for the credential each time")]
    public async Task Should_UseTheCurrentCredential_When_TheAppChangesIt()
    {
        using var openBao = new VersionedOpenBao();
        int asked = 0;
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = _ => ValueTask.FromResult($"s.{Interlocked.Increment(ref asked)}");
        using var key = new OpenBaoSigningKey(options);

        await MakeTokenAsync(key);
        await MakeTokenAsync(key);

        openBao.Requests.Select(request => request.Credential).Should().Equal("s.1", "s.2", "s.3");
    }

    /// <summary>Only a 200 from the right address, of at most 1 MB, counts as the key.</summary>
    [Theory(DisplayName = "OpenBao request: takes no key when the answer")]
    [MemberData(nameof(WrongAnswers))]
    public async Task Should_MakeNoToken_When_TheAnswerWithTheKeyDoesNotCount(string name)
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        openBao.OnAnswer = ChangeFor(HttpMethod.Get, name);

        await ShouldFailAsync(() => MakeTokenAsync(key));

        openBao.Signs.Should().Be(0);
        openBao.OnAnswer = null;
        (await MakeTokenAsync(key)).Should().NotBeEmpty();
    }

    /// <summary>The same holds for a signature. These answers do not say that the version is too old, so nothing is tried again.</summary>
    [Theory(DisplayName = "OpenBao request: takes no signature when the answer")]
    [MemberData(nameof(WrongAnswers))]
    public async Task Should_MakeNoToken_When_TheAnswerWithTheSignatureDoesNotCount(string name)
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        openBao.OnAnswer = ChangeFor(HttpMethod.Post, name);

        await ShouldFailAsync(() => MakeTokenAsync(key));

        openBao.Reads.Should().Be(1);
        openBao.Signs.Should().Be(1);
        openBao.OnAnswer = null;
        (await MakeTokenAsync(key)).Should().NotBeEmpty();
    }

    /// <summary>
    /// The library stops waiting after 10 seconds on the app's clock, also for code of the app that does not look at the
    /// cancellation. Nobody canceled, so the error is not a cancellation.
    /// </summary>
    [Theory(DisplayName = "OpenBao request: gives an error after 10 seconds without")]
    [MemberData(nameof(Waits))]
    public async Task Should_GiveAnError_When_TheAnswerNeverComes(string wait)
    {
        using var openBao = new VersionedOpenBao();
        var clock = new FakeTimeProvider(TestClock.s_noon);
        (OpenBaoSigningKey key, Task reached) = NeverAnswering(openBao, wait, clock);
        using OpenBaoSigningKey disposedAtTheEnd = key;

        Task<string> making = MakeTokenAsync(key);
        await reached.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        clock.Advance(TimeSpan.FromSeconds(10) - TimeSpan.FromMilliseconds(1));
        await Task.Delay(TimeSpan.FromMilliseconds(100), TestContext.Current.CancellationToken);
        making.IsCompleted.Should().BeFalse("the time is not over yet");
        clock.Advance(TimeSpan.FromMilliseconds(1));

        // This is less than 10 seconds, so a limit on another clock would be seen.
        InvalidOperationException error = await ShouldFailAsync(
            () => making.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        error.Message.Should().Contain("10 seconds");
    }

    /// <summary>A caller that cancels gets its cancellation at once, also when code of the app does not look at it.</summary>
    [Theory(DisplayName = "OpenBao request: ends for a caller that cancels while it waits for")]
    [MemberData(nameof(Waits))]
    public async Task Should_ThrowOperationCanceled_When_TheCallerCancels(string wait)
    {
        using var openBao = new VersionedOpenBao();
        (OpenBaoSigningKey key, Task reached) = NeverAnswering(openBao, wait, new FakeTimeProvider(TestClock.s_noon));
        using OpenBaoSigningKey disposedAtTheEnd = key;
        using var cancellation = new CancellationTokenSource();

        Task<string> making = MakeTokenAsync(key, cancellation.Token);
        await reached.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        await cancellation.CancelAsync();

        Func<Task> act = () => making.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>An export has its own read, which a caller can cancel too. The request itself ends with it.</summary>
    [Fact(DisplayName = "OpenBao request: ends the request of an export that is canceled")]
    public async Task Should_EndTheRequest_When_AnExportIsCanceled()
    {
        using var openBao = new VersionedOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());
        using var cancellation = new CancellationTokenSource();
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        openBao.OnAnswer = async (_, answer, ct) =>
        {
            await using CancellationTokenRegistration registration = ct.Register(ended.SetResult);
            await cancellation.CancelAsync();
            await ended.Task;
            throw new IOException("The connection is gone.");
        };

        Func<Task> act = async () => await key.ExportPublicJwkAsync(cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        await ended.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
    }

    /// <summary>The app's function learns that its caller gave up, so it can stop its own work.</summary>
    [Fact(DisplayName = "OpenBao request: tells the app's function that an export is canceled")]
    public async Task Should_TellTheFunctionOfTheApp_When_AnExportIsCanceled()
    {
        using var openBao = new VersionedOpenBao();
        using var cancellation = new CancellationTokenSource();
        var told = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = async ct =>
        {
            await using CancellationTokenRegistration registration = ct.Register(told.SetResult);
            await cancellation.CancelAsync();
            await told.Task;
            return VersionedOpenBao.Credential;
        };
        using var key = new OpenBaoSigningKey(options);

        Func<Task> act = async () => await key.ExportPublicJwkAsync(cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        await told.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
    }

    private static Task<HttpResponseMessage> WithStatus(HttpResponseMessage answer, HttpStatusCode status)
    {
        answer.StatusCode = status;
        return Task.FromResult(answer);
    }

    private static Func<HttpRequestMessage, HttpResponseMessage, CancellationToken, Task<HttpResponseMessage>> ChangeFor(
        HttpMethod method,
        string name) =>
        (request, answer, _) => request.Method == method ? s_wrongAnswers[name](request, answer) : Task.FromResult(answer);

    /// <summary>Makes a key that waits for one thing forever, and a task that ends when it does.</summary>
    private static (OpenBaoSigningKey Key, Task Reached) NeverAnswering(
        VersionedOpenBao openBao,
        string wait,
        TimeProvider clock)
    {
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        OpenBaoOptions options = openBao.NewOptions();
        if (wait == "the credential")
        {
            options.GetToken = async _ =>
            {
                reached.SetResult();
                await Task.Delay(Timeout.Infinite, CancellationToken.None);
                return VersionedOpenBao.Credential;
            };
        }

        HttpMethod held = wait == "the key" ? HttpMethod.Get : HttpMethod.Post;
        openBao.OnAnswer = async (request, answer, _) =>
        {
            if (request.Method == held)
            {
                reached.SetResult();
                await Task.Delay(Timeout.Infinite, CancellationToken.None);
            }

            return answer;
        };

        return (new OpenBaoSigningKey(options, clock), reached.Task);
    }

    /// <summary>Asserts an error that names OpenBao and the key, with no credential and no inner error.</summary>
    private static async Task<InvalidOperationException> ShouldFailAsync(Func<Task> act)
    {
        InvalidOperationException error = (await act.Should().ThrowAsync<InvalidOperationException>()).Which;
        error.Message.Should().Contain("OpenBao").And.Contain(VersionedOpenBao.KeyName);
        error.InnerException.Should().BeNull();
        error.ToString().Should().NotContain(VersionedOpenBao.Credential);

        return error;
    }

    private static Task<string> MakeTokenAsync(OpenBaoSigningKey key, CancellationToken? ct = null) =>
        new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key }).CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience },
            ct ?? TestContext.Current.CancellationToken);
}
