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
    /// The API answers 503 while its record cannot say which proofs are new. It works again when the date is late enough for
    /// every proof that the record forgot, and the first request is still refused.
    /// </summary>
    /// <param name="step">How many seconds the date goes ahead each time.</param>
    /// <param name="steps">How often the date goes ahead, with a good request each time.</param>
    [Theory(DisplayName = "DPoP API: answers 503 after the date came back and accepts the first request only once")]
    [InlineData(181, 1)]
    [InlineData(200, 2)]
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

        // Each step ahead made the record forget the request of the step before.
        DateTimeOffset lastForgottenEnd = start + TimeSpan.FromSeconds((steps - 1) * step) + s_keepFor;
        scenario.Clock.AdjustTime(lastForgottenEnd - TimeSpan.FromSeconds(30));
        await api.ShouldAnswerAsync(caller.GoodRequest(), s_unavailable, "a good request just before the record can answer");

        scenario.Clock.AdjustTime(lastForgottenEnd);
        await api.ShouldAcceptGoodRequestAsync(caller);
        await api.ShouldAnswerAsync(first, DPoPAnswer.ProofRefused, "the first request when the record answers again");
    }

    /// <summary>
    /// The clocks of the API and the caller are both ahead, and are then corrected. The date comes to the time of the proof
    /// for the second time, and goes past it.
    /// </summary>
    [Fact(DisplayName = "DPoP API: accepts a request only once when both clocks were ahead and were corrected")]
    public async Task Should_AcceptTheRequestOnce_When_BothClocksWereAhead()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartWithAsync(scenario, new DPoPOptions { RunsAsOneCopy = true });
        DateTimeOffset start = scenario.Clock.GetUtcNow();

        // The first use is at 400 seconds. At 581 the record forgets it, and at 200 the clocks are right again.
        scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(400));
        DPoPRequest first = caller.GoodRequest();
        await api.ShouldAnswerAsync(first, DPoPAnswer.Accepted, "the first request");
        scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(581));
        await api.ShouldAcceptGoodRequestAsync(caller);
        scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(200));
        await api.ShouldAnswerAsync(caller.GoodRequest(), s_unavailable, "a good request after the correction");

        foreach (int seconds in new[] { 400, 430, 460 })
        {
            scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(seconds));
            await api.ShouldAnswerAsync(first, s_unavailable, $"the first request at {seconds} seconds");
        }

        scenario.Clock.AdjustTime(start + TimeSpan.FromSeconds(551));
        await api.ShouldAnswerAsync(first, DPoPAnswer.ProofRefused, "the first request when the record answers again");
        await api.ShouldAcceptGoodRequestAsync(caller);
    }
}
