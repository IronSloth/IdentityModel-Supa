using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>What an API says about an encrypted token that holds another encrypted token.</summary>
public class NestedEncryptedTokenTests
{
    /// <summary>The reason is in the app's log. The caller gets the answer of any token that does not open.</summary>
    [Fact(DisplayName = "Nested encrypted token: only the log says what is wrong")]
    public async Task Should_TellOnlyTheLog_When_AnEncryptedTokenHoldsAnother()
    {
        await using var scenario = new EncryptedScenario();
        using var log = new LogCollector();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Signed.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
                log.AddTo(services);
            },
            app => app.MapGet("/me", () => TokenScenario.Subject).RequireAuthorization());
        string good = scenario.GoodEncryptedToken();
        (await AskAsync(app, good)).Should().StartWith("200 ", "the token inside alone is the control");
        string nested = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId).Seal(good);

        string doesNotOpen = await AskAsync(app, $"{good[..good.LastIndexOf('.')]}.AAAAAAAAAAAAAAAAAAAAAA");
        string answer = await AskAsync(app, nested);

        answer.Should().StartWith("401 ").And.Be(doesNotOpen);
        log.PackageEvents.Should().ContainSingle(entry => entry.Text.Contains("could not be decrypted"));
        log.PackageEvents.Should().ContainSingle(entry => entry.Text.Contains("holds another encrypted token"))
            .Which.Level.Should().Be(LogLevel.Information);
    }

    /// <summary>Sends a token, and writes the status and every header but <c>Date</c> as one text.</summary>
    private static async Task<string> AskAsync(WebApplication app, string token)
    {
        HttpContext context = await app.GetTestServer().SendAsync(
            request =>
            {
                request.Request.Method = HttpMethods.Get;
                request.Request.Path = "/me";
                request.Request.Headers.Authorization = $"Bearer {token}";
            },
            TestContext.Current.CancellationToken);
        IEnumerable<string> headers = context.Response.Headers
            .Where(header => header.Key != "Date")
            .Select(header => $"{header.Key}: {header.Value}");

        return $"{context.Response.StatusCode} {string.Join(" | ", headers)}";
    }
}
