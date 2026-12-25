using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.IssuerKeys;

/// <summary>AC-37: unknown key IDs cause at most one more read of the key set in 5 minutes.</summary>
[Trait("AC", "AC-37")]
public class UnknownKeyIdTests
{
    private const int TokenCount = 1000;
    private const int SentAtOnce = 50;

    /// <summary>The clock stands still while the tokens are sent. The good token goes with every 50 of them.</summary>
    [Fact(DisplayName = "AC-37: 1000 tokens with unknown key IDs cause at most one more read")]
    public async Task Should_ReadAtMostOnceMore_When_KeyIdsAreUnknown()
    {
        await using var scenario = new KeyRefreshScenario();
        string good = scenario.LongToken(scenario.K1);
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            scenario.Clock,
            afterSetup: null,
            TestContext.Current.CancellationToken);
        (await SendAsync(good)).Should().Be(StatusCodes.Status200OK);
        scenario.Issuer.KeySetReads.Should().Be(1, "the first token causes the first read");

        await SendUnknownKeyIdsAsync();
        int extraReads = scenario.Issuer.KeySetReads - 1;
        scenario.MoveTo(TimeSpan.FromMinutes(5));
        await SendUnknownKeyIdsAsync();
        int laterReads = scenario.Issuer.KeySetReads - 1 - extraReads;

        extraReads.Should().BeLessThanOrEqualTo(1);
        laterReads.Should().BeLessThanOrEqualTo(1, "no read is due 5 minutes after the first one");

        async Task SendUnknownKeyIdsAsync()
        {
            foreach (int[] batch in Enumerable.Range(0, TokenCount).Chunk(SentAtOnce))
            {
                string[] tokens = [.. batch.Select(_ => scenario.LongToken(scenario.K1, Guid.NewGuid().ToString()))];
                Task<int[]> unknown = Task.WhenAll(tokens.Select(SendAsync));
                int during = await SendAsync(good);

                (await unknown).Should().HaveCount(SentAtOnce).And.OnlyContain(status => status == 401);
                during.Should().Be(StatusCodes.Status200OK, "the good token was sent with them");
            }

            (await SendAsync(good)).Should().Be(StatusCodes.Status200OK, "the good token was sent after them");
        }

        // Only the status counts here, because TestApi counts endpoint runs for one request at a time.
        async Task<int> SendAsync(string token) =>
            (await api.GetMeAsync($"Bearer {token}", TestContext.Current.CancellationToken)).Status;
    }
}
