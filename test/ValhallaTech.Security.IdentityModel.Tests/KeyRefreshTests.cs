using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests with a whole validator what a read of the issuer's keys does to the checks.</summary>
public sealed class KeyRefreshTests : IDisposable
{
    private const string LateError = "The answer of KeyRefreshTests came too late.";

    /// <summary>Ends a test that would otherwise wait forever. No test needs this time.</summary>
    private static readonly TimeSpan s_longestWait = TimeSpan.FromMinutes(1);

    private readonly SplitClock _clock = new();
    private readonly ECDsa _key = TestKeys.NewP384();
    private readonly Issuer _issuer;
    private readonly TokenValidator _validator;

    /// <summary>Makes an issuer that works, and a validator that trusts it.</summary>
    public KeyRefreshTests()
    {
        _issuer = new Issuer(_key);
        _validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                BackchannelHttpHandler = _issuer,
            },
            _clock);
    }

    /// <summary>A handler that goes on after the cancellation does not make the read any longer.</summary>
    [Fact(DisplayName = "Key refresh: ends a read after 10 seconds when the handler goes on")]
    public async Task Should_EndTheRead_When_TheHandlerIgnoresTheCancellation()
    {
        _issuer.Answer = new TaskCompletionSource<HttpResponseMessage>().Task;

        Task<TokenCheckResult> check = CheckAsync("k1");
        _clock.Move(TimeSpan.FromSeconds(9));
        bool isEarly = check.IsCompleted;
        _clock.Move(TimeSpan.FromSeconds(1));
        TokenCheckResult result = await check;
        _issuer.Answer = null;
        _clock.Move(TimeSpan.FromMinutes(5));
        TokenCheckResult next = await CheckAsync("k1");

        isEarly.Should().BeFalse("9 seconds are allowed");
        (result.IsValid, result.IssuerUnavailable).Should().Be((false, true));
        (next.IsValid, next.IssuerUnavailable).Should().Be((true, false), "the next read works");
    }

    /// <summary>
    /// The answer to a background read fails after the read has ended. Nobody waits for it any more, and still .NET has no
    /// error to report that nobody saw.
    /// </summary>
    [Fact(DisplayName = "Key refresh: leaves no unobserved error when an answer fails late")]
    public async Task Should_LeaveNoUnobservedError_When_TheAnswerFailsLate()
    {
        var unobserved = new List<string>();
        EventHandler<UnobservedTaskExceptionEventArgs> note = (_, e) =>
        {
            lock (unobserved)
            {
                unobserved.Add(e.Exception.ToString());
            }
        };
        TaskScheduler.UnobservedTaskException += note;
        try
        {
            await FailLateAsync();
            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= note;
        }

        lock (unobserved)
        {
            unobserved.Should().NotContain(error => error.Contains(LateError));
        }
    }

    /// <summary>A failed read shows in every result, also when the token is refused for a reason of its own.</summary>
    [Fact(DisplayName = "Key refresh: says for a refused token that the last read failed")]
    public async Task Should_SayIssuerIsUnavailable_When_ATokenIsRefusedForAnotherReason()
    {
        using ECDsa otherKey = TestKeys.NewP384();
        string wrongSignature = TestToken.Sign(otherKey, "k1");
        TokenCheckResult before = await _validator.CheckAsync(wrongSignature, TestContext.Current.CancellationToken);
        _issuer.Answer = Task.FromException<HttpResponseMessage>(new HttpRequestException("The issuer is down."));
        _clock.Move(TimeSpan.FromMinutes(5));

        TokenCheckResult unknownKey = await CheckAsync("k2");
        TokenCheckResult after = await _validator.CheckAsync(wrongSignature, TestContext.Current.CancellationToken);

        (before.IsValid, before.IssuerUnavailable).Should().Be((false, false));
        (unknownKey.IsValid, unknownKey.IssuerUnavailable).Should().Be((false, true));
        (after.IsValid, after.IssuerUnavailable).Should().Be((false, true));
        after.Error.Should().Be(before.Error, "the signature is still what is wrong");
        after.IssuerReadNumber.Should().BeGreaterThan(before.IssuerReadNumber, "it is about a later read");
    }

    /// <summary>The token is signed with a key of another kind under the ID of the issuer's key.</summary>
    [Fact(DisplayName = "Key refresh: says that the alg is not the algorithm of the key")]
    public async Task Should_SayTheAlgDoesNotFit_When_ItIsNotTheAlgorithmOfTheKey()
    {
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        TokenCheckResult result = await _validator.CheckAsync(
            TestToken.Sign(otherKey, "k1"),
            TestContext.Current.CancellationToken);

        result.Error.Should().Be("The token's alg is not the algorithm of its key.");
    }

    /// <summary>The keys can be read, and none has the ID of the token.</summary>
    [Fact(DisplayName = "Key refresh: says that the kid names no key")]
    public async Task Should_SayTheKidNamesNoKey_When_TheIssuerHasNoSuchKey()
    {
        TokenCheckResult result = await CheckAsync("k2");

        result.Error.Should().Be("The token's kid names no key of its issuer.");
    }

    /// <summary>Keys that the app gave have no age. The issuer is never asked for them.</summary>
    [Fact(DisplayName = "Key refresh: keys from the app count for as long as it runs")]
    public async Task Should_KeepTheKeysOfTheApp_When_HoursHavePassed()
    {
        var options = new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            BackchannelHttpHandler = _issuer,
        };
        options.IssuerKeys.Add(TestKeys.Public(_key, "k1", "ES384").ToJsonWebKey());
        _clock.Move(TimeSpan.FromHours(-3));
        var validator = new TokenValidator(options, _clock);

        foreach (int minutes in new[] { 0, 30, 30, 60, 60 })
        {
            _clock.Move(TimeSpan.FromMinutes(minutes));
            TokenCheckResult result = await validator.CheckAsync(
                TestToken.Sign(_key, "k1"),
                TestContext.Current.CancellationToken);
            (result.IsValid, result.IssuerUnavailable).Should().Be((true, false));
        }

        _issuer.Requests.Should().Be(0);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _issuer.Dispose();
        _key.Dispose();
    }

    private Task<TokenCheckResult> CheckAsync(string keyId) =>
        _validator.CheckAsync(TestToken.Sign(_key, keyId), TestContext.Current.CancellationToken)
            .WaitAsync(s_longestWait, TestContext.Current.CancellationToken);

    /// <summary>
    /// Runs a background read whose answer fails after 10 seconds. It is a method of its own, so that nothing of the read is
    /// still held when it returns.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private async Task FailLateAsync()
    {
        _clock.Move(TimeSpan.FromMinutes(-30));
        (await CheckAsync("k1")).IsValid.Should().BeTrue();
        var answer = new TaskCompletionSource<HttpResponseMessage>();
        _issuer.Answer = answer.Task;
        _clock.Move(TimeSpan.FromMinutes(30));
        (await CheckAsync("k1")).IsValid.Should().BeTrue("the old keys still count");
        _issuer.Requests.Should().Be(3, "the background read has sent its first request");

        // The unknown key ID waits until the read has ended.
        Task<TokenCheckResult> end = CheckAsync("k2");
        _clock.Move(TimeSpan.FromSeconds(10));
        (await end).IssuerUnavailable.Should().BeTrue();
        _issuer.Answer = null;

        // HttpClient turns a late HttpRequestException into a cancellation, which is never unobserved. This one it passes on.
        answer.SetException(new InvalidOperationException(LateError));
    }

    /// <summary>Publishes the key as <c>k1</c>.</summary>
    /// <param name="key">The key. It stays the test's to dispose.</param>
    private sealed class Issuer(ECDsa key) : HttpMessageHandler
    {
        private const string KeySet = $"{TestToken.Issuer}/keys";

        private int _requests;

        /// <summary>The answer to every request, or null while the issuer works. It ignores the cancellation.</summary>
        internal Task<HttpResponseMessage>? Answer { get; set; }

        /// <summary>How many requests came.</summary>
        internal int Requests => Volatile.Read(ref _requests);

        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            JsonObject body = request.RequestUri?.AbsoluteUri == KeySet
                ? new JsonObject { ["keys"] = new JsonArray(TestKeys.Public(key, "k1", "ES384")) }
                : new JsonObject { ["issuer"] = TestToken.Issuer, ["jwks_uri"] = KeySet };

            return Answer ?? Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body.ToJsonString()),
                RequestMessage = request,
            });
        }
    }
}
