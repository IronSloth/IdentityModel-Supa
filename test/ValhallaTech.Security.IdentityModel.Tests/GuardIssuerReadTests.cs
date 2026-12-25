using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests what the read of an issuer's keys requires: an <c>https</c> address, status 200, and an answer within 10 seconds.
/// Every test first shows that the same documents are read when the requirement is met.
/// </summary>
public class GuardIssuerReadTests
{
    private const string Metadata = $"{TestToken.Issuer}/.well-known/openid-configuration";
    private const string KeySet = $"{TestToken.Issuer}/keys";

    /// <summary>The key set is read from an <c>https</c> address only, also when another address has the right one.</summary>
    [Fact(DisplayName = "Issuer read: needs an https address for the key set")]
    public async Task Should_SayIssuerIsUnavailable_When_KeySetAddressIsHttp()
    {
        using ECDsa key = TestKeys.NewP384();
        using var https = new Issuer(key);
        using var http = new Issuer(key) { KeySetAddress = "http://issuer.test/keys" };

        TokenCheckResult control = await CheckAsync(https, key);
        TokenCheckResult result = await CheckAsync(http, key);

        control.IsValid.Should().BeTrue("the same key set counts at its https address");
        ShouldBeUnavailable(result);
    }

    /// <summary>A document counts only in an answer with status 200, also when it is the right document.</summary>
    [Theory(DisplayName = "Issuer read: needs status 200 for")]
    [InlineData(Metadata, Label = "the metadata document")]
    [InlineData(KeySet, Label = "the key set")]
    public async Task Should_SayIssuerIsUnavailable_When_RightDocumentHasAnotherStatus(string address)
    {
        using ECDsa key = TestKeys.NewP384();
        using var working = new Issuer(key);
        using var failing = new Issuer(key) { FailingAddress = address };

        TokenCheckResult control = await CheckAsync(working, key);
        TokenCheckResult result = await CheckAsync(failing, key);

        control.IsValid.Should().BeTrue("the same documents count with status 200");
        ShouldBeUnavailable(result);
    }

    /// <summary>A read ends after 10 seconds on the app's clock. The test moves that clock and never waits itself.</summary>
    [Fact(DisplayName = "Issuer read: ends after 10 seconds on the clock of the app")]
    public async Task Should_EndRead_When_TenSecondsHavePassed()
    {
        using ECDsa key = TestKeys.NewP384();
        using var inTime = new Issuer(key) { Gate = new TaskCompletionSource() };
        using var tooLate = new Issuer(key) { Gate = new TaskCompletionSource() };
        var inTimeClock = new MovingClock();
        var tooLateClock = new MovingClock();

        Task<TokenCheckResult> control = CheckAsync(inTime, key, inTimeClock);
        inTimeClock.Advance(TimeSpan.FromSeconds(9));
        inTime.LastRequest.IsCancellationRequested.Should().BeFalse("9 seconds are allowed");
        inTime.Gate.SetResult();
        (await control).IsValid.Should().BeTrue("an answer after 9 seconds counts");

        Task<TokenCheckResult> check = CheckAsync(tooLate, key, tooLateClock);
        tooLate.LastRequest.CanBeCanceled.Should().BeTrue("the request was sent");
        tooLateClock.Advance(TimeSpan.FromSeconds(10));
        tooLate.LastRequest.IsCancellationRequested.Should().BeTrue("a read may take 10 seconds");
        ShouldBeUnavailable(await check);
    }

    private static Task<TokenCheckResult> CheckAsync(HttpMessageHandler issuer, ECDsa key, TimeProvider? clock = null)
    {
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                BackchannelHttpHandler = issuer,
            },
            clock ?? new TestClock(TestClock.s_noon));

        return validator.CheckAsync(TestToken.Sign(key, "k1"), TestContext.Current.CancellationToken);
    }

    private static void ShouldBeUnavailable(TokenCheckResult result)
    {
        result.IsValid.Should().BeFalse();
        result.IssuerUnavailable.Should().BeTrue();
        result.Identity.Should().BeNull();
    }

    /// <summary>Publishes the key as <c>k1</c>. Every answer holds the right document, whatever its status.</summary>
    /// <param name="key">The key. It stays the test's to dispose.</param>
    private sealed class Issuer(ECDsa key) : HttpMessageHandler
    {
        private readonly string _keySet =
            new JsonObject { ["keys"] = new JsonArray(TestKeys.Public(key, "k1", "ES384")) }.ToJsonString();

        /// <summary>The address that the metadata document names, and that has the key set.</summary>
        internal string KeySetAddress { get; init; } = KeySet;

        /// <summary>The address that answers with status 503, or null for none.</summary>
        internal string? FailingAddress { get; init; }

        /// <summary>Holds every answer back until it is completed. It is completed from the start by default.</summary>
        internal TaskCompletionSource Gate { get; init; } = NewOpenGate();

        /// <summary>The cancellation of the last request.</summary>
        internal CancellationToken LastRequest { get; private set; }

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            LastRequest = cancellationToken;
            await Gate.Task.WaitAsync(cancellationToken);

            string? address = request.RequestUri?.AbsoluteUri;
            string body = address == KeySetAddress
                ? _keySet
                : new JsonObject { ["issuer"] = TestToken.Issuer, ["jwks_uri"] = KeySetAddress }.ToJsonString();

            return new HttpResponseMessage(
                address == FailingAddress ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
            {
                Content = new StringContent(body),
                RequestMessage = request,
            };
        }

        private static TaskCompletionSource NewOpenGate()
        {
            var gate = new TaskCompletionSource();
            gate.SetResult();
            return gate;
        }
    }

    /// <summary>A clock that moves only when the test moves it, and then runs the timers that are due.</summary>
    private sealed class MovingClock : TimeProvider
    {
        private readonly List<ManualTimer> _timers = [];
        private DateTimeOffset _now = TestClock.s_noon;

        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => _now;

        /// <inheritdoc/>
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(this, () => callback(state));
            timer.Change(dueTime, period);
            _timers.Add(timer);
            return timer;
        }

        /// <summary>Moves the clock.</summary>
        internal void Advance(TimeSpan time)
        {
            _now += time;
            _timers.ForEach(timer => timer.RunWhenDue());
        }

        /// <summary>A timer that runs once.</summary>
        /// <param name="clock">The clock that the timer follows.</param>
        /// <param name="run">What the timer does.</param>
        private sealed class ManualTimer(MovingClock clock, Action run) : ITimer
        {
            private DateTimeOffset? _due;

            /// <inheritdoc/>
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                _due = dueTime == Timeout.InfiniteTimeSpan ? null : clock._now + dueTime;
                return true;
            }

            /// <inheritdoc/>
            public void Dispose() => _due = null;

            /// <inheritdoc/>
            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }

            /// <summary>Runs the timer when its time has come.</summary>
            internal void RunWhenDue()
            {
                if (_due <= clock._now)
                {
                    _due = null;
                    run();
                }
            }
        }
    }
}
