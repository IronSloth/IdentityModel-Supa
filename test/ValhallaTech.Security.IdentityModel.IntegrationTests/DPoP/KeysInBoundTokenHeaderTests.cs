using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-8: keys named inside a token are never used or fetched, also with DPoP on.</summary>
[Trait("AC", "AC-8")]
public class KeysInBoundTokenHeaderTests
{
    /// <summary>What each row puts in the token's header, which <c>kid</c> it sends, and who signs.</summary>
    private static readonly Dictionary<string, (string Field, string? KeyId, bool IsSignedByK1)> s_rows = new()
    {
        ["refuses an untrusted key in jwk with kid k1"] = ("jwk", "k1", false),
        ["refuses an untrusted key in jwk without a kid"] = ("jwk", null, false),
        ["refuses an untrusted key behind jku with kid k1"] = ("jku", "k1", false),
        ["refuses an untrusted key behind jku without a kid"] = ("jku", null, false),
        ["refuses an untrusted key behind x5u with kid k1"] = ("x5u", "k1", false),
        ["refuses an untrusted key behind x5u without a kid"] = ("x5u", null, false),
        ["refuses an untrusted key in x5c with kid k1"] = ("x5c", "k1", false),
        ["refuses an untrusted key in x5c without a kid"] = ("x5c", null, false),
        ["accepts the good token with jku and does not fetch it"] = ("jku", "k1", true),
        ["accepts the good token with x5u and does not fetch it"] = ("x5u", "k1", true),
    };

    /// <summary>One case per token.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-8 T-4 with DPoP on", s_rows.Keys);

    /// <summary>
    /// Only the issuer's own key counts, and nothing asks the address in the header for a key. Each token names the caller's
    /// key and comes with a good proof.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_IgnoreTheKeyInTheHeader_When_ABoundTokenNamesOne(string row)
    {
        (string field, string? keyId, bool isSignedByK1) = s_rows[row];
        await using var scenario = new TokenScenario();
        TestKey untrusted = scenario.CreateKey(keyId ?? "k1", "ES384");
        using X509Certificate2 certificate = untrusted.CreateCertificate(scenario.Clock.GetUtcNow());
        await using KeyListener listener = await KeyListener.StartAsync(untrusted, certificate);
        var caller = new DPoPCaller(scenario);
        string token = caller.Bind(scenario.GoodToken())
            .WithHeader("kid", keyId)
            .WithHeader(field, field switch
            {
                "jwk" => untrusted.PublicJwk(),
                "x5c" => new JsonArray(Convert.ToBase64String(certificate.RawData)),
                _ => $"{listener.Address}/{field}",
            })
            .SignedBy(isSignedByK1 ? scenario.K1 : untrusted);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);

        await api.ShouldAnswerAsync(
            caller.RequestWith(token),
            isSignedByK1 ? DPoPAnswer.Accepted : DPoPAnswer.TokenRefused,
            row);

        listener.RequestCount.Should().Be(0);
        scenario.Issuers.Requests.Should().OnlyContain(address => address.Host == "issuer.test");
    }

    /// <summary>A web server on a free port that serves the untrusted key and its certificate, and counts requests.</summary>
    private sealed class KeyListener : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private int _requestCount;

        private KeyListener(TestKey key, X509Certificate2 certificate)
        {
            string keySet = new JsonObject { ["keys"] = new JsonArray(key.PublicJwk()) }.ToJsonString();
            string pem = certificate.ExportCertificatePem();
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0));
            _app = builder.Build();
            _app.Run(context =>
            {
                Interlocked.Increment(ref _requestCount);

                return context.Response.WriteAsync(context.Request.Path == "/jku" ? keySet : pem);
            });
        }

        public string Address => _app.Urls.Single();

        public int RequestCount => Volatile.Read(ref _requestCount);

        /// <summary>Starts the server, shows that it answers and counts, and sets the count back to 0.</summary>
        public static async Task<KeyListener> StartAsync(TestKey key, X509Certificate2 certificate)
        {
            CancellationToken cancellationToken = TestContext.Current.CancellationToken;
            var listener = new KeyListener(key, certificate);
            try
            {
                await listener._app.StartAsync(cancellationToken);
                using var client = new HttpClient();
                string keySet = await client.GetStringAsync(new Uri($"{listener.Address}/jku"), cancellationToken);
                string pem = await client.GetStringAsync(new Uri($"{listener.Address}/x5u"), cancellationToken);

                keySet.Should().Contain("\"keys\"");
                pem.Should().Contain("BEGIN CERTIFICATE");
                Interlocked.Exchange(ref listener._requestCount, 0).Should().Be(2);

                return listener;
            }
            catch
            {
                await listener.DisposeAsync();
                throw;
            }
        }

        public ValueTask DisposeAsync() => _app.DisposeAsync();
    }
}
