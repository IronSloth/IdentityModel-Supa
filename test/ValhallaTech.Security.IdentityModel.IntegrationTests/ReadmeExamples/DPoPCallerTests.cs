using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: dpop-caller
using Duende.AccessTokenManagement;
using Duende.AccessTokenManagement.DPoP;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>dpop-caller</c>.</summary>
[Trait("AC", "AC-60")]
public class DPoPCallerTests
{
    /// <summary>The example gets a token for its key, and a DPoP API of the library accepts its call.</summary>
    [Fact(DisplayName = "AC-60 readme example dpop-caller: calls a DPoP API with a token for its key")]
    public async Task Should_GetTheAnswerOfTheApi_When_TheExampleCallsIt()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions { RunsAsOneCopy = true },
            hasRealClock: true);
        using var proofKey = SigningKey.Generate();
        string[] args =
        [
            "--Orders:TokenEndpoint=https://login.example.com/token",
            "--Orders:ClientId=web-shop",
            "--Orders:ClientSecret=not-a-real-one",
            $"--Orders:ProofKey={await proofKey.ExportPrivateJwkAsync(TestContext.Current.CancellationToken)}",
        ];
        using var tokenEndpoint = new TokenEndpoint(scenario);
        using HttpMessageHandler apiHandler = api.CreateHandler();

        string answer = await RunAsync(args, tokenEndpoint, apiHandler);

        answer.Should().Be(TokenScenario.Subject);
    }

    private static async Task<string> RunAsync(string[] args, TokenEndpoint tokenEndpoint, HttpMessageHandler api)
    {
        #region example: dpop-caller
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
        string Setting(string name) => builder.Configuration[name]
            ?? throw new InvalidOperationException($"The setting {name} is missing.");

        var clientName = ClientCredentialsClientName.Parse("orders");
        builder.Services.AddClientCredentialsTokenManagement().AddClient(clientName, client =>
        {
            client.TokenEndpoint = new Uri(Setting("Orders:TokenEndpoint"));
            client.ClientId = ClientId.Parse(Setting("Orders:ClientId"));
            client.ClientSecret = ClientSecret.Parse(Setting("Orders:ClientSecret"));

            // A private P-384 JWK with the alg ES384. Keep it in the app's secret store, like the client secret.
            client.DPoPJsonWebKey = DPoPProofKey.Parse(Setting("Orders:ProofKey"));
        });

        // This client gets a token for the key, and sends each request with the token and a new proof.
        builder.Services.AddClientCredentialsHttpClient(
            "orders",
            clientName,
            client => client.BaseAddress = new Uri("https://orders.example.com"));
        #endregion
        builder.Logging.ClearProviders();
        builder.Services.AddHttpClient(ClientCredentialsTokenManagementDefaults.BackChannelHttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => tokenEndpoint);
        builder.Services.AddHttpClient("orders").ConfigurePrimaryHttpMessageHandler(() => api);
        #region example: dpop-caller

        using IHost host = builder.Build();
        HttpClient orders = host.Services.GetRequiredService<IHttpClientFactory>().CreateClient("orders");
        string answer = await orders.GetStringAsync("/me");
        #endregion

        return answer;
    }

    /// <summary>The issuer's token endpoint. It gives a token for the key of the proof that comes with the request.</summary>
    /// <param name="scenario">Makes the tokens.</param>
    private sealed class TokenEndpoint(TokenScenario scenario) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            JsonElement header = TestToken.ReadHeader(request.Headers.GetValues("DPoP").Single());
            JsonObject jwk = JsonObject.Create(header.GetProperty("jwk"))!; // A proof always has an object there.
            string token = scenario.GoodToken()
                .WithClaim("cnf", new JsonObject { ["jkt"] = DPoPCaller.ThumbprintOf(jwk) })
                .SignedBy(scenario.K1);

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new JsonObject
                {
                    ["access_token"] = token,
                    ["token_type"] = "DPoP",
                    ["expires_in"] = 600,
                }),
                RequestMessage = request,
            });
        }
    }
}
