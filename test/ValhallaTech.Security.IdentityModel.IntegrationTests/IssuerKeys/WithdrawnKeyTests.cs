using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.IssuerKeys;

/// <summary>AC-34: a withdrawn key stops working within 1 hour.</summary>
[Trait("AC", "AC-34")]
public class WithdrawnKeyTests
{
    private const string OnlyK1 = "refuses k1 from 60 minutes on when the issuer removes it";
    private const string EveryKey = "refuses k1 and k2 from 60 minutes on when the issuer publishes an empty key set";

    private static readonly int[] s_minutes = [60, 61, 90, 120];

    /// <summary>One case per run and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-34 T-6", [OnlyK1, EveryKey]);

    /// <summary>The issuer stays reachable, and the app is not restarted. Both tokens are accepted before the change.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheKey_When_TheIssuerHasWithdrawnIt(string row, Route route)
    {
        await using var scenario = new KeyRefreshScenario();
        TestKey k2 = scenario.CreateKey("k2");
        scenario.Issuer.Publish(scenario.K1, k2);
        string token1 = scenario.LongToken(scenario.K1);
        string token2 = scenario.LongToken(k2);
        await using TokenChecker checker = await TokenChecker.StartAsync(route, scenario.Configure, scenario.Clock);
        await checker.ShouldAcceptAsync(token1, "the k1 token before the change");
        await checker.ShouldAcceptAsync(token2, "the k2 token before the change");

        scenario.Issuer.Publish(row == OnlyK1 ? [k2] : []);

        foreach (int minute in s_minutes)
        {
            scenario.MoveTo(TimeSpan.FromMinutes(minute));
            await checker.ShouldRefuseAsync(token1, $"the k1 token after {minute} minutes");
            await checker.ShouldAnswerAsync(row == OnlyK1, token2, $"the k2 token after {minute} minutes");
        }
    }

    /// <summary>
    /// An issuer can withdraw a key while its answer is on the way. So the 60 minutes count from the start of the read, which
    /// takes 9 seconds here.
    /// </summary>
    [Fact(DisplayName = "AC-34 T-6: counts the 60 minutes from the start of the last successful read", Timeout = 60_000)]
    public async Task Should_CountFromTheStartOfTheRead_When_TheReadTakesTime()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var gate = new TaskCompletionSource();
        await using var scenario = new KeyRefreshScenario();
        scenario.Issuer.Gate = gate.Task;
        string token = scenario.LongToken(scenario.K1);
        await using TokenChecker checker = await TokenChecker.StartAsync(Route.Direct, scenario.Configure, scenario.Clock);

        Task firstCheck = checker.ShouldAcceptAsync(token, "the token whose check reads the keys");
        await Task.WhenAny(firstCheck, scenario.Issuer.RequestWaits).WaitAsync(ct);
        scenario.MoveTo(TimeSpan.FromSeconds(9));
        gate.SetResult();
        await firstCheck.WaitAsync(ct);
        scenario.Issuer.State = IssuerState.SendsStatus503;

        scenario.MoveTo(new TimeSpan(0, 59, 59));
        await checker.ShouldAcceptAsync(token, "the token 59:59 after the read started");
        scenario.MoveTo(TimeSpan.FromMinutes(60));
        await checker.ShouldRefuseAsync(token, "the token 60:00 after the read started");
    }
}
