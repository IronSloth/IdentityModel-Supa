using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>What an API that runs as one copy answers when the date of its clock goes ahead and comes back.</summary>
public class DateChangeTests
{
    private static readonly TimeSpan s_keepFor = TimeSpan.FromSeconds(180);

    /// <summary>The whole answer while the record cannot say what is new.</summary>
    private static readonly DPoPAnswer s_unavailable =
        new(StatusCodes.Status503ServiceUnavailable, string.Empty, string.Empty, 0);

    /// <summary>
    /// The API answers 503 while its record cannot say which proofs are new. After the keep time it works again, and
    /// the first request is still refused.
    /// </summary>
    /// <param name="step">How many seconds the date goes ahead each time.</param>
    /// <param name="steps">How often the date goes ahead, with a good request each time.</param>
    [Theory(DisplayName = "DPoP API: answers 503 after the date came back and accepts the first request only once")]
    [InlineData(181, 1)]
    [InlineData(86_400, 2)]
    public async Task Should_AnswerUnavailable_When_TheDateComesBack(int step, int steps)
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartWithAsync(scenario, new DPoPOptions { RunsAsOneCopy = true });
        DateTimeOffset start = scenario.Clock.GetUtcNow();
        DPoPRequest first = caller.GoodRequest();
        await api.ShouldAnswerAsync(first, DPoPAnswer.Accepted, "the first request");
        for (int i = 1; i <= steps; i++)
        {
            scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(i * step));
            await api.ShouldAcceptGoodRequestAsync(caller);
        }

        scenario.Clock.AdjustTime(start);
        await api.ShouldAnswerAsync(first, s_unavailable, "the first request again");
        await api.ShouldAnswerAsync(caller.GoodRequest(), s_unavailable, "a good request");

        scenario.Clock.AdjustTime(start + s_keepFor);
        await api.ShouldAcceptGoodRequestAsync(caller);
        await api.ShouldAnswerAsync(first, DPoPAnswer.ProofRefused, "the first request after the keep time");
    }
}
