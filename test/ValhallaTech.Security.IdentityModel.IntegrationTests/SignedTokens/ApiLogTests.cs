using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>What the API writes to the app's log.</summary>
public class ApiLogTests
{
    private const string Provider = "https://provider.test";
    private const string OtherAudience = "https://other.test";

    private static readonly Dictionary<string, Func<TokenScenario, string>> s_tokens = new()
    {
        ["an accepted token"] = scenario => scenario.GoodToken().SignedBy(scenario.K1),
        ["a token for another audience"] = scenario =>
            scenario.GoodToken().WithClaim("aud", OtherAudience).SignedBy(scenario.K1),
        ["a token of an unknown issuer"] = scenario => scenario.GoodToken().WithClaim("iss", Provider).SignedBy(scenario.K1),
        ["a token with a wrong signature"] = scenario => scenario.GoodToken().SignedBy(scenario.CreateKey("k1", "ES384")),
        ["a token cut off halfway"] = scenario =>
        {
            string token = scenario.GoodToken().SignedBy(scenario.K1);

            return token[..(token.Length / 2)];
        },
        ["a token with claims that are not JSON"] = scenario => TestToken.Write(
            scenario.GoodToken().Header.ToJsonString(),
            TokenScenario.Subject,
            data => scenario.K1.Sign(data, "ES384")),
    };

    /// <summary>One case per token.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("API log", s_tokens.Keys);

    /// <summary>No event of the whole app, at any level, holds the token, a part of it or a claim value.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_LogNoPartOfTheToken_When_ItIsChecked(string row)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var log = new LogCollector();
        string token = s_tokens[row](scenario);
        await using TestApi api = await TestApi.StartAsync(scenario.Configure, scenario.Clock, log.AddTo, cancellationToken);

        await api.GetMeAsync($"Bearer {token}", cancellationToken);

        log.PackageEvents.Should().NotBeEmpty("the collector sees the events of the check");
        string[] secrets =
            [.. token.Split('.'), TokenScenario.Subject, TokenScenario.Issuer, Provider, OtherAudience];
        foreach (LogEvent entry in log.Events)
        {
            entry.Text.Should().NotContainAny(secrets);
        }
    }

    /// <summary>The app's log says why a token was refused, once and at level Information.</summary>
    [Fact(DisplayName = "API log: gives the reason for a refused token at Information")]
    public async Task Should_LogTheReason_When_ATokenIsRefused()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var log = new LogCollector();
        await using TestApi api = await TestApi.StartAsync(scenario.Configure, scenario.Clock, log.AddTo, cancellationToken);

        await api.GetMeAsync($"Bearer {s_tokens["a token for another audience"](scenario)}", cancellationToken);

        log.PackageEvents.Should().ContainSingle(entry => entry.Text.Contains("The token is for another audience."))
            .Which.Level.Should().Be(LogLevel.Information);
    }

    /// <summary>
    /// Many requests at the same time, and later ones, give one warning for one outage. Tokens of an issuer that works, and
    /// malformed ones, come between them.
    /// </summary>
    [Fact(DisplayName = "API log: warns once when issuer keys cannot be read")]
    public async Task Should_WarnOnce_When_KeysOfAnIssuerCannotBeRead()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var log = new LogCollector();
        TestKey unpublished = scenario.CreateKey("p1", "RS256");
        string unreadable = $"Bearer {scenario.TokenFor(Provider, unpublished).SignedBy(unpublished)}";
        string good = $"Bearer {scenario.GoodToken().SignedBy(scenario.K1)}";
        await using TestApi api = await TestApi.StartAsync(
            options =>
            {
                scenario.Configure(options);
                options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256"));
            },
            scenario.Clock,
            log.AddTo,
            cancellationToken);

        ApiAnswer[] answers = await Task.WhenAll(Enumerable.Range(0, 32).Select(
            _ => Task.Run(() => api.GetMeAsync(unreadable, cancellationToken), cancellationToken)));
        ApiAnswer between = await api.GetMeAsync(good, cancellationToken);
        await api.GetMeAsync("Bearer malformed", cancellationToken);
        ApiAnswer later = await api.GetMeAsync(unreadable, cancellationToken);

        answers.Append(later).Should().AllBeEquivalentTo(ApiAnswer.Refused);
        between.Should().Be(ApiAnswer.Accepted);
        LogEvent warning = log.PackageEvents.Should().ContainSingle(entry => entry.Level >= LogLevel.Warning).Which;
        warning.Level.Should().Be(LogLevel.Warning);
        warning.Text.Should().Contain($"issuer {Provider} could not be read").And.NotContain(TokenScenario.Issuer);
    }
}
