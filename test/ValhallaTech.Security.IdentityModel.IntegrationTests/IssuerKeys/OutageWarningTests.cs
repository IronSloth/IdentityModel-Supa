using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.IssuerKeys;

/// <summary>The warning in the app's log about issuer keys that cannot be read.</summary>
public class OutageWarningTests
{
    /// <summary>
    /// Every read here runs in the background, and every token is accepted. The first outage lasts for two failed reads.
    /// </summary>
    [Fact(DisplayName = "API log: warns once for each outage while the last keys still count")]
    public async Task Should_WarnOnceForEachOutage_When_BackgroundReadsFail()
    {
        await using var scenario = new KeyRefreshScenario();
        using var log = new LogCollector();
        string token = scenario.LongToken(scenario.K1);
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            scenario.Clock,
            log.AddTo,
            TestContext.Current.CancellationToken);
        await SendAtAsync(0);

        scenario.Issuer.State = IssuerState.SendsStatus503;
        int beforeOutage = await SendAtAsync(29);
        int firstOutage = await SendAtAsync(30, 31, 32, 36, 37);
        scenario.Issuer.State = IssuerState.Works;
        int afterwards = await SendAtAsync(42, 43);
        scenario.Issuer.State = IssuerState.SendsStatus503;
        int secondOutage = await SendAtAsync(72, 73, 74);

        beforeOutage.Should().Be(0);
        firstOutage.Should().Be(1);
        afterwards.Should().Be(1, "the issuer works again");
        secondOutage.Should().Be(2);
        scenario.Issuer.KeySetReads.Should().Be(2, "the other reads fail at the metadata document");

        async Task<int> SendAtAsync(params int[] minutes)
        {
            foreach (int minute in minutes)
            {
                scenario.MoveTo(TimeSpan.FromMinutes(minute));
                ApiAnswer answer = await api.GetMeAsync($"Bearer {token}", TestContext.Current.CancellationToken);
                answer.Should().Be(ApiAnswer.Accepted, "the keys still count after {0} minutes", minute);
            }

            return log.PackageEvents.Count(entry => entry.Level == LogLevel.Warning);
        }
    }
}
