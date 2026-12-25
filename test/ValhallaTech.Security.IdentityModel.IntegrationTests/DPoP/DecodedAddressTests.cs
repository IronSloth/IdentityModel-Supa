using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Duende.AccessTokenManagement;
using Duende.AccessTokenManagement.DPoP;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>Some clients write the address in a proof decoded. These tests use a real Kestrel server.</summary>
public class DecodedAddressTests
{
    private const string Origin = "http://api.test";

    /// <summary>The client sends the path encoded and names it decoded, and the server reads both as one path.</summary>
    /// <param name="sent">The path in the request.</param>
    /// <param name="named">The path in the proof.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof that has the path decoded")]
    [InlineData("/users/a%20b", "/users/a b")]
    [InlineData("/users/caf%C3%A9", "/users/caf\u00e9")]
    [InlineData("/users/caf%C3%A9%20x", "/users/caf\u00e9 x")]
    [InlineData("/users/caf%C3%A9%20x", "/users/caf\u00e9%20x")]
    [InlineData("/users/%E4%B8%AD%F0%9F%98%80", "/users/\u4e2d\ud83d\ude00")]
    public async Task Should_AcceptTheProof_When_ItHasThePathDecoded(string sent, string named)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, sent, Origin + named, isAccepted: true);
        await api.ShouldAnswerAsync(caller, Origin + sent, Origin + named, isAccepted: true);
    }

    /// <summary>An encoded percent sign makes another path, however the proof writes it.</summary>
    /// <param name="sent">The path in the request.</param>
    /// <param name="named">The path in the proof.</param>
    [Theory(DisplayName = "DPoP on Kestrel: keeps an encoded space apart from an encoded percent sign")]
    [InlineData("/users/a%2520b", "/users/a%20b")]
    [InlineData("/users/a%2520b", "/users/a b")]
    [InlineData("/users/a%20b", "/users/a%2520b")]
    [InlineData("/users/a%20b", "/users/a%25%32%30b")]
    public async Task Should_RefuseTheProof_When_ThePercentSignIsEncoded(string sent, string named)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, sent, Origin + sent, isAccepted: true);

        await api.ShouldAnswerAsync(caller, sent, Origin + named, isAccepted: false);
    }

    /// <summary><c>Duende.AccessTokenManagement</c> makes the proof and sends the request to the server.</summary>
    /// <param name="path">The path that the app gives to the client.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof from Duende.AccessTokenManagement for an encoded path")]
    [InlineData("/users/7")]
    [InlineData("/users/a b")]
    [InlineData("/users/a%20b")]
    [InlineData("/users/caf\u00e9")]
    [InlineData("/users/caf%C3%A9")]
    [InlineData("/users/7?q=a%20b")]
    public async Task Should_AcceptTheProof_When_DuendeMakesIt(string path)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow); // The client uses the real time.
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        using var tokenEndpoint = new TokenEndpoint(new DPoPCaller(scenario));
        await using ServiceProvider services = AddDuendeClient(tokenEndpoint).BuildServiceProvider();
        using HttpClient client = services.GetRequiredService<IHttpClientFactory>().CreateClient("api");

        using HttpResponseMessage response = await client.GetAsync(new Uri(api.Address + path), cancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync(cancellationToken)).Should().Be(TokenScenario.Subject);
    }

    /// <summary>Sets the client up as its documentation says, with a test handler as the token endpoint.</summary>
    private static ServiceCollection AddDuendeClient(TokenEndpoint tokenEndpoint)
    {
        var name = ClientCredentialsClientName.Parse("caller");
        var services = new ServiceCollection();
        services.AddClientCredentialsTokenManagement().AddClient(name, client =>
        {
            client.TokenEndpoint = new Uri($"{TokenScenario.Issuer}/token");
            client.ClientId = ClientId.Parse("caller");
            client.ClientSecret = ClientSecret.Parse("not-a-real-one");
            client.DPoPJsonWebKey = DPoPProofKey.Parse(tokenEndpoint.Caller.Key.PrivateJwk().ToJsonString());
        });
        services.AddHttpClient(ClientCredentialsTokenManagementDefaults.BackChannelHttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => tokenEndpoint);
        services.AddClientCredentialsHttpClient("api", name);

        return services;
    }

    /// <summary>The issuer's token endpoint. It always gives a new bound token to the caller.</summary>
    /// <param name="caller">The caller.</param>
    private sealed class TokenEndpoint(DPoPCaller caller) : HttpMessageHandler
    {
        /// <summary>The caller that the tokens are bound to.</summary>
        public DPoPCaller Caller => caller;

        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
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
