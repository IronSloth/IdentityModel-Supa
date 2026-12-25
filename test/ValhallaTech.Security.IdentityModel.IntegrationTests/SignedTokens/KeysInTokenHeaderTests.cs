using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-8: keys named inside a token are never used or fetched. DPoP is off here.</summary>
[Trait("AC", "AC-8")]
public class KeysInTokenHeaderTests
{
    /// <summary>
    /// What each row puts in the header, the scheme when that is an address, which <c>kid</c> it sends, and who signs.
    /// The issuer publishes <c>k1</c> only.
    /// </summary>
    private static readonly Dictionary<string, (string Field, string? Scheme, string? KeyId, bool IsSignedByK1)> s_rows = new()
    {
        ["refuses an untrusted key in jwk with kid k1"] = ("jwk", null, "k1", false),
        ["refuses an untrusted key in jwk without a kid"] = ("jwk", null, null, false),
        ["refuses an untrusted key behind jku with kid k1"] = ("jku", "http", "k1", false),
        ["refuses an untrusted key behind jku without a kid"] = ("jku", "http", null, false),
        ["refuses an untrusted key behind x5u with kid k1"] = ("x5u", "http", "k1", false),
        ["refuses an untrusted key behind x5u without a kid"] = ("x5u", "http", null, false),
        ["refuses an untrusted key in x5c with kid k1"] = ("x5c", null, "k1", false),
        ["refuses an untrusted key in x5c without a kid"] = ("x5c", null, null, false),
        ["accepts the good token with jku and does not fetch it"] = ("jku", "http", "k1", true),
        ["accepts the good token with x5u and does not fetch it"] = ("x5u", "http", "k1", true),
        ["refuses an untrusted key behind an https jku with kid k1"] = ("jku", "https", "k1", false),
        ["refuses an untrusted key behind an https jku without a kid"] = ("jku", "https", null, false),
        ["refuses an untrusted key behind an https x5u with kid k1"] = ("x5u", "https", "k1", false),
        ["refuses an untrusted key behind an https x5u without a kid"] = ("x5u", "https", null, false),
        ["refuses an untrusted key in jwk with the unknown kid k2"] = ("jwk", null, "k2", false),
        ["refuses an untrusted key behind jku with the unknown kid k2"] = ("jku", "http", "k2", false),
        ["refuses an untrusted key behind an https jku with the unknown kid k2"] = ("jku", "https", "k2", false),
        ["refuses an untrusted key behind x5u with the unknown kid k2"] = ("x5u", "http", "k2", false),
        ["refuses an untrusted key behind an https x5u with the unknown kid k2"] = ("x5u", "https", "k2", false),
        ["refuses an untrusted key in x5c with the unknown kid k2"] = ("x5c", null, "k2", false),
        ["accepts the good token with an https jku and does not fetch it"] = ("jku", "https", "k1", true),
        ["accepts the good token with an https x5u and does not fetch it"] = ("x5u", "https", "k1", true),
    };

    /// <summary>One case per token and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-8 T-4", s_rows.Keys);

    /// <summary>Only the issuer's own key counts, and nothing asks the address in the header for a key.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_IgnoreTheKeyInTheHeader_When_ATokenNamesOne(string row, Route route)
    {
        (string field, string? scheme, string? keyId, bool isSignedByK1) = s_rows[row];
        await using var scenario = new TokenScenario();
        TestKey untrusted = scenario.CreateKey(keyId ?? "k1", "ES384");
        using X509Certificate2 certificate = untrusted.CreateCertificate(scenario.Clock.GetUtcNow());
        await using KeyListener listener = await KeyListener.StartAsync(untrusted, certificate);
        string token = scenario.GoodToken()
            .WithHeader("kid", keyId)
            .WithHeader(field, field switch
            {
                "jwk" => untrusted.PublicJwk(),
                "jku" => $"{listener.AddressOf(scheme)}/keys",
                "x5u" => $"{listener.AddressOf(scheme)}/certificate",
                _ => new JsonArray(Convert.ToBase64String(certificate.RawData)),
            })
            .SignedBy(isSignedByK1 ? scenario.K1 : untrusted);
        TokenChecker checker = await scenario.StartAsync(route);

        await checker.ShouldAnswerAsync(isSignedByK1, token, row);

        listener.ConnectionCount.Should().Be(0);
        scenario.Issuers.Requests.Should().OnlyContain(address => address.Host == "issuer.test");
    }

    /// <summary>
    /// A real web server that serves the untrusted key, on a free port for http and one for https. It counts connections
    /// and not requests, so it also sees a client that connects and then does not trust the certificate.
    /// </summary>
    private sealed class KeyListener : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly X509Certificate2 _serverCertificate;
        private readonly string _keySet;
        private int _connectionCount;

        private KeyListener(TestKey key, X509Certificate2 certificate)
        {
            // Windows cannot serve https with a key that is only in memory. There, this copy's key is a file in the
            // user's key folder, and DisposeAsync deletes it.
            _serverCertificate = X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), password: null);
            _keySet = new JsonObject { ["keys"] = new JsonArray(key.PublicJwk()) }.ToJsonString();
            string pem = certificate.ExportCertificatePem();

            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(server =>
            {
                server.Listen(IPAddress.Loopback, 0, CountConnections);
                server.Listen(IPAddress.Loopback, 0, endpoint =>
                {
                    CountConnections(endpoint);
                    endpoint.UseHttps(_serverCertificate);
                });
            });
            _app = builder.Build();
            _app.Run(context => context.Response.WriteAsync(context.Request.Path == "/keys" ? _keySet : pem));
        }

        public int ConnectionCount => Volatile.Read(ref _connectionCount);

        /// <summary>Starts the server, shows that it answers and counts, and sets the count back to 0.</summary>
        public static async Task<KeyListener> StartAsync(TestKey key, X509Certificate2 certificate)
        {
            var listener = new KeyListener(key, certificate);
            try
            {
                await listener._app.StartAsync(TestContext.Current.CancellationToken);
                await listener.ShouldCountEveryClientAsync();

                return listener;
            }
            catch
            {
                await listener.DisposeAsync();
                throw;
            }
        }

        /// <summary>The start of the server's address for a scheme.</summary>
        public string AddressOf(string? scheme) =>
            _app.Urls.Single(address => address.StartsWith($"{scheme}://", StringComparison.Ordinal));

        public async ValueTask DisposeAsync()
        {
            await _app.DisposeAsync();
            if (OperatingSystem.IsWindows())
            {
                // The key is never null, because the constructor loads the certificate with its private key.
                using var key = (ECDsaCng)_serverCertificate.GetECDsaPrivateKey()!;
                key.Key.Delete();
            }

            _serverCertificate.Dispose();
        }

        private void CountConnections(ListenOptions endpoint) => endpoint.Use(next => connection =>
        {
            Interlocked.Increment(ref _connectionCount);

            return next(connection);
        });

        /// <summary>Fetches the key by http, by https, and by https with a client that does not trust the server.</summary>
        private async Task ShouldCountEveryClientAsync()
        {
            CancellationToken cancellationToken = TestContext.Current.CancellationToken;
            using var handler = new HttpClientHandler
            {
                CheckCertificateRevocationList = true,
                ServerCertificateCustomValidationCallback = (_, served, _, _) => _serverCertificate.Equals(served),
            };
            using var client = new HttpClient(handler);
            using var otherClient = new HttpClient();

            string byHttp = await client.GetStringAsync(new Uri($"{AddressOf("http")}/keys"), cancellationToken);
            string byHttps = await client.GetStringAsync(new Uri($"{AddressOf("https")}/keys"), cancellationToken);
            Func<Task> withoutTrust = () =>
                otherClient.GetStringAsync(new Uri($"{AddressOf("https")}/keys"), cancellationToken);

            byHttp.Should().Be(_keySet);
            byHttps.Should().Be(_keySet);
            await withoutTrust.Should().ThrowAsync<HttpRequestException>();
            Interlocked.Exchange(ref _connectionCount, 0).Should().Be(3);
        }
    }
}
