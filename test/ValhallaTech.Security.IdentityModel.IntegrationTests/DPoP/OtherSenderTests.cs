using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Duende.AccessTokenManagement;
using Duende.AccessTokenManagement.DPoP;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>
/// AC-46: proofs from two independent senders are accepted. Both senders use the real time, so the API does too.
/// </summary>
[Trait("AC", "AC-46")]
public class OtherSenderTests(NodeHelper node)
{
    private static readonly string[] s_methods = ["GET", "POST"];

    /// <summary>One case per method.</summary>
    public static IEnumerable<TheoryDataRow<string>> PanvaRows =>
        TestRows.Once("AC-46 accepts a proof from panva dpop once", s_methods);

    /// <summary>One case per method.</summary>
    public static IEnumerable<TheoryDataRow<string>> DuendeRows =>
        TestRows.Once("AC-46 accepts a proof from Duende.AccessTokenManagement once", s_methods);

    /// <summary>panva's <c>dpop</c> makes the proof in Node.</summary>
    [Theory]
    [MemberData(nameof(PanvaRows))]
    public async Task Should_AcceptTheProofOnce_When_PanvaMakesIt(string method)
    {
        await using TokenScenario scenario = NewScenario();
        await using DPoPApi api = await StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        string token = caller.BoundToken();
        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "proof",
                ["alg"] = "ES384",
                ["key"] = caller.Key.PrivateJwk(),
                ["htm"] = method,
                ["htu"] = DPoPCaller.Address,
                ["accessToken"] = token,
            },
            TestContext.Current.CancellationToken);
        answer.GetProperty("ok").GetBoolean().Should().BeTrue("panva dpop must make the proof, and answered {0}", answer);
        var request = new DPoPRequest($"DPoP {token}", answer.GetProperty("token").GetString()) { Method = method };

        await api.ShouldAnswerAsync(request, DPoPAnswer.Accepted, "the proof from panva dpop");
        await api.ShouldAnswerAsync(request, DPoPAnswer.ProofRefused, "the same proof again");
    }

    /// <summary>
    /// <c>Duende.AccessTokenManagement</c> gets a token for its key from the token endpoint, and then calls the API with it.
    /// </summary>
    [Theory]
    [MemberData(nameof(DuendeRows))]
    public async Task Should_AcceptTheProofOnce_When_DuendeMakesIt(string method)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using TokenScenario scenario = NewScenario();
        await using DPoPApi api = await StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        using var tokenEndpoint = new TokenEndpoint(caller);
        using var sent = new RequestCollector(api.CreateHandler());
        await using ServiceProvider services = AddDuendeClient(caller, tokenEndpoint, sent).BuildServiceProvider();
        using HttpClient client = services.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        using var message = new HttpRequestMessage(new HttpMethod(method), DPoPCaller.Address);

        using HttpResponseMessage response = await client.SendAsync(message, cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync(cancellationToken)).Should().Be(TokenScenario.Subject);
        DPoPRequest request = sent.Requests.Should().ContainSingle().Subject;
        await api.ShouldAnswerAsync(request, DPoPAnswer.ProofRefused, "the same proof again");
    }

    private static TokenScenario NewScenario()
    {
        var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow);

        return scenario;
    }

    private static Task<DPoPApi> StartAsync(TokenScenario scenario) => DPoPApi.StartWithAsync(
        scenario,
        new DPoPOptions { SharedProofRecord = _ => new SharedRecord(TimeProvider.System) },
        hasRealClock: true);

    /// <summary>Sets the client up as its documentation says, with test handlers in place of the network.</summary>
    private static ServiceCollection AddDuendeClient(
        DPoPCaller caller,
        TokenEndpoint tokenEndpoint,
        RequestCollector sent)
    {
        var name = ClientCredentialsClientName.Parse("caller");
        var services = new ServiceCollection();
        services.AddClientCredentialsTokenManagement().AddClient(name, client =>
        {
            client.TokenEndpoint = new Uri($"{TokenScenario.Issuer}/token");
            client.ClientId = ClientId.Parse("caller");
            client.ClientSecret = ClientSecret.Parse("not-a-real-one");
            client.DPoPJsonWebKey = DPoPProofKey.Parse(caller.Key.PrivateJwk().ToJsonString());
        });
        services.AddHttpClient(ClientCredentialsTokenManagementDefaults.BackChannelHttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => tokenEndpoint);
        services.AddClientCredentialsHttpClient("api", name).ConfigurePrimaryHttpMessageHandler(() => sent);

        return services;
    }

    /// <summary>
    /// The issuer's token endpoint. It gives a bound token to the caller, and only for a request with a proof of the caller's
    /// key.
    /// </summary>
    /// <param name="caller">The caller.</param>
    private sealed class TokenEndpoint(DPoPCaller caller) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            JsonElement header = TestToken.ReadHeader(request.Headers.GetValues("DPoP").Single());
            var jwk = JsonObject.Create(header.GetProperty("jwk"));
            jwk.Should().NotBeNull();
            DPoPCaller.ThumbprintOf(jwk).Should().Be(DPoPCaller.ThumbprintOf(caller.PublicJwk()));

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new JsonObject
                {
                    ["access_token"] = caller.BoundToken(),
                    ["token_type"] = "DPoP",
                    ["expires_in"] = 600,
                }),
                RequestMessage = request,
            });
        }
    }

    /// <summary>Keeps what the client sends to the API.</summary>
    /// <param name="api">Sends the request on to the API.</param>
    private sealed class RequestCollector(HttpMessageHandler api) : DelegatingHandler(api)
    {
        /// <summary>The requests so far.</summary>
        public List<DPoPRequest> Requests { get; } = [];

        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string[] proofs = request.Headers.TryGetValues("DPoP", out IEnumerable<string>? values) ? [.. values] : [];
            Requests.Add(new DPoPRequest(request.Headers.Authorization?.ToString(), proofs) { Method = request.Method.Method });

            return base.SendAsync(request, cancellationToken);
        }
    }
}
