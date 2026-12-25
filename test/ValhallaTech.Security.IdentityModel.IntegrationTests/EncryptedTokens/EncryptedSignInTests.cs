using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>What the API does with the signed token inside an encrypted one, apart from checking it.</summary>
public class EncryptedSignInTests
{
    /// <summary>The sign-in ends with the <c>exp</c> of the signed token inside.</summary>
    [Fact(DisplayName = "Encrypted sign-in: ends when the token inside does")]
    public async Task Should_EndWithTheTokenInside_When_TokenIsAccepted()
    {
        await using var scenario = new EncryptedScenario();
        long expires = scenario.Signed.Clock.GetUtcNow().ToUnixTimeSeconds() + 321;
        DateTimeOffset? end = null;
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Signed.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
            },
            app => app
                .MapGet("/me", (HttpContext context) =>
                {
                    end = context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Properties?.ExpiresUtc;
                })
                .RequireAuthorization());
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
            .Seal(scenario.Signed.GoodToken().WithClaim("exp", expires).SignedBy(scenario.Signed.K1));

        (int status, _) = await app.GetAsync("/me", token);

        status.Should().Be(StatusCodes.Status200OK);
        end.Should().Be(DateTimeOffset.FromUnixTimeSeconds(expires));
    }

    /// <summary>
    /// Encrypted tokens of two issuers whose keys cannot be read give one warning for each issuer, however often they come.
    /// </summary>
    [Fact(DisplayName = "Encrypted sign-in: warns once for each issuer whose keys cannot be read")]
    public async Task Should_WarnOncePerIssuer_When_KeysOfTwoIssuersCannotBeRead()
    {
        string[] providers = ["https://provider-1.test", "https://provider-2.test"];
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new EncryptedScenario();
        using var log = new LogCollector();
        TestKey unpublished = scenario.Signed.CreateKey("p1", "RS256");
        await using TestApi api = await TestApi.StartAsync(
            options =>
            {
                scenario.Configure(options);
                foreach (string provider in providers)
                {
                    options.OutsideProviders.Add(new OutsideProvider(provider, "RS256"));
                }
            },
            scenario.Signed.Clock,
            log.AddTo,
            cancellationToken);
        (await api.GetMeAsync($"Bearer {scenario.GoodEncryptedToken()}", cancellationToken))
            .Should().Be(ApiAnswer.Accepted, "the good encrypted token is the control");

        foreach (string provider in providers.Concat(providers))
        {
            string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
                .Seal(scenario.Signed.TokenFor(provider, unpublished).SignedBy(unpublished));
            (await api.GetMeAsync($"Bearer {token}", cancellationToken)).Should().Be(ApiAnswer.Refused);
        }

        log.PackageEvents.Count(entry => entry.Level == LogLevel.Warning).Should().Be(providers.Length);
    }
}
