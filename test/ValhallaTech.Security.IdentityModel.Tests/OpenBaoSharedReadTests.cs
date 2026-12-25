using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the read of a key that several callers share: who may join one that is running, and what becomes of one that
/// nobody waits for anymore.
/// </summary>
public class OpenBaoSharedReadTests
{
    private const int RefusedCallers = 3;
    private static readonly TimeSpan s_longWait = TimeSpan.FromSeconds(30);

    /// <summary>One row for each thing that can fail after its caller gave up.</summary>
    public static IEnumerable<TheoryDataRow<string>> Waits => TestRows.Named(["the key", "the credential", "the signature"]);

    /// <summary>
    /// A read that began before a refusal can still give the refused version. So the callers that were refused start a new
    /// one, and share it. A caller that comes later joins that one too.
    /// </summary>
    [Fact(DisplayName = "OpenBao shared read: one new read serves all callers after a refusal while an older read runs")]
    public async Task Should_StartOneNewRead_When_TheRunningOneBeganBeforeTheRefusal()
    {
        using var openBao = new VersionedOpenBao();
        var clock = new FakeTimeProvider(TestClock.s_noon);
        Stop? credential = null;
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = async _ =>
        {
            await (credential?.HoldAsync() ?? Task.CompletedTask);
            return VersionedOpenBao.Credential;
        };
        using var key = new OpenBaoSigningKey(options, clock);
        await MakeTokenAsync(key);

        // These callers take version 1 from the kept details, and wait before they ask for a signature.
        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
        var beforeSigning = new Stop();
        credential = beforeSigning;
        Task<string>[] refused = [.. Enumerable.Range(0, RefusedCallers).Select(_ => MakeTokenAsync(key))];
        await beforeSigning.WaitUntilReachedAsync(RefusedCallers);
        credential = null;

        // The kept details are too old now, so this caller starts a read. OpenBao still answers with version 1.
        clock.Advance(TimeSpan.FromSeconds(1));
        var olderRead = new Stop();
        openBao.OnAnswer = HoldReads(olderRead);
        Task<string> early = MakeTokenAsync(key);
        await olderRead.WaitUntilReachedAsync(1);

        clock.Advance(TimeSpan.FromSeconds(1));
        openBao.LatestVersion = 2;
        openBao.FirstSigningVersion = 2;
        var newerRead = new Stop();
        openBao.OnAnswer = HoldReads(newerRead);
        beforeSigning.Open();
        await newerRead.WaitUntilReachedAsync(1);
        Task<string> late = MakeTokenAsync(key);
        await WaitUntilAsync(() => openBao.Signs == 1 + RefusedCallers);
        newerRead.Open();

        string[] tokens = await Task.WhenAll([.. refused, late]).WaitAsync(s_longWait, TestContext.Current.CancellationToken);
        tokens.Should().AllSatisfy(token => ShouldBeSignedByVersion2(openBao, token));
        olderRead.Open();
        ShouldBeSignedByVersion2(openBao, await early.WaitAsync(s_longWait, TestContext.Current.CancellationToken));
        openBao.Reads.Should().Be(3, "the first token, the older read and the one after the refusals each need one");
    }

    /// <summary>
    /// The library looks at the error of everything that it waited for, also when the caller gave up before. .NET then has
    /// no unobserved error to report.
    /// </summary>
    [Theory(DisplayName = "OpenBao shared read: leaves no unobserved error when every caller canceled before the failure of")]
    [MemberData(nameof(Waits))]
    public async Task Should_LeaveNoUnobservedError_When_ItFailsAfterEveryCallerCanceled(string wait)
    {
        string control = $"control {Guid.NewGuid():N}";
        string name = $"key-{Guid.NewGuid():N}";
        var unobserved = new ConcurrentQueue<string>();
        EventHandler<UnobservedTaskExceptionEventArgs> note = (_, e) => unobserved.Enqueue(e.Exception.ToString());
        TaskScheduler.UnobservedTaskException += note;
        try
        {
            await CancelThenFailAsync(wait, name);
            await Task.Delay(TimeSpan.FromMilliseconds(200), TestContext.Current.CancellationToken);
            LeaveUnobserved(control);

            await WaitUntilAsync(() =>
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                return unobserved.Any(error => error.Contains(control, StringComparison.Ordinal));
            });
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= note;
        }

        unobserved.Should().NotContain(error => error.Contains(name, StringComparison.Ordinal));
    }

    /// <summary>Lets the only caller give up, and then lets what it waited for fail with an error that holds the name.</summary>
    private static async Task CancelThenFailAsync(string wait, string name)
    {
        using var openBao = new VersionedOpenBao();
        using var cancellation = new CancellationTokenSource();
        var stop = new Stop();
        OpenBaoOptions options = openBao.NewOptions();
        options.KeyName = name;
        if (wait == "the credential")
        {
            options.GetToken = async _ =>
            {
                await stop.HoldAsync();
                throw new IOException(name);
            };
        }

        HttpMethod held = wait == "the key" ? HttpMethod.Get : HttpMethod.Post;
        openBao.OnAnswer = async (request, answer, _) =>
        {
            if (request.Method == held)
            {
                await stop.HoldAsync();
                throw new IOException(name);
            }

            return answer;
        };
        using var key = new OpenBaoSigningKey(options);

        Task making = wait == "the credential"
            ? key.ExportPublicJwkAsync(cancellation.Token).AsTask()
            : MakeTokenAsync(key, cancellation.Token);
        await stop.WaitUntilReachedAsync(1);
        await cancellation.CancelAsync();
        Func<Task> act = () => making.WaitAsync(s_longWait, TestContext.Current.CancellationToken);
        await act.Should().ThrowAsync<OperationCanceledException>();
        stop.Open();
    }

    /// <summary>Makes an error that .NET reports, so a test knows when the report has come.</summary>
    private static void LeaveUnobserved(string message) => _ = Task.FromException(new IOException(message));

    private static Func<HttpRequestMessage, HttpResponseMessage, CancellationToken, Task<HttpResponseMessage>> HoldReads(
        Stop stop) =>
        async (request, answer, _) =>
        {
            if (request.Method == HttpMethod.Get)
            {
                await stop.HoldAsync();
            }

            return answer;
        };

    private static async Task WaitUntilAsync(Func<bool> isTrue)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(s_longWait);
        while (!isTrue())
        {
            await Task.Delay(TimeSpan.FromMilliseconds(10), timeout.Token);
        }
    }

    private static void ShouldBeSignedByVersion2(VersionedOpenBao openBao, string token) =>
        VersionedOpenBao.Read(token).Should().Be((openBao.KeyIdOf(2), 2));

    private static Task<string> MakeTokenAsync(OpenBaoSigningKey key, CancellationToken? ct = null) =>
        new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key }).CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience },
            ct ?? TestContext.Current.CancellationToken);

    /// <summary>A place where work waits until the test opens it.</summary>
    private sealed class Stop
    {
        private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _reached;

        /// <summary>Waits here.</summary>
        internal Task HoldAsync()
        {
            Interlocked.Increment(ref _reached);
            return _opened.Task;
        }

        /// <summary>Waits until this many have come here.</summary>
        internal Task WaitUntilReachedAsync(int count) => WaitUntilAsync(() => Volatile.Read(ref _reached) >= count);

        /// <summary>Lets all of them go on.</summary>
        internal void Open() => _opened.SetResult();
    }
}
