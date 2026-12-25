using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.IssuerKeys;

/// <summary>AC-36: a new key works without a restart.</summary>
[Trait("AC", "AC-36")]
public class NewKeyTests
{
    /// <summary>The k2 token is sent once a minute, and the k1 token beside it.</summary>
    [Fact(DisplayName = "AC-36: accepts a new key within 5 minutes and the old key throughout")]
    public async Task Should_AcceptTheNewKey_When_FiveMinutesHavePassed()
    {
        await using var scenario = new KeyRefreshScenario();
        string token1 = scenario.LongToken(scenario.K1);
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            scenario.Clock,
            afterSetup: null,
            TestContext.Current.CancellationToken);
        (await SendAsync(token1)).Should().Be(ApiAnswer.Accepted, "the key set holds k1");

        scenario.MoveTo(TimeSpan.FromMinutes(10));
        TestKey k2 = scenario.CreateKey("k2");
        scenario.Issuer.Publish(scenario.K1, k2);
        string token2 = scenario.LongToken(k2);
        List<ApiAnswer> newKey = [];
        List<ApiAnswer> oldKey = [];
        for (int minute = 0; minute <= 5; minute++)
        {
            scenario.MoveTo(TimeSpan.FromMinutes(10 + minute));
            newKey.Add(await SendAsync(token2));
            oldKey.Add(await SendAsync(token1));
        }

        newKey[^1].Should().Be(ApiAnswer.Accepted, "k2 was published 5 minutes ago");
        oldKey.Should().OnlyContain(answer => answer == ApiAnswer.Accepted, "k1 is still published");

        Task<ApiAnswer> SendAsync(string token) =>
            api.GetMeAsync($"Bearer {token}", TestContext.Current.CancellationToken);
    }

    /// <summary>Two callers wait for the read that finds the new key. The one that started it gives up.</summary>
    [Fact(DisplayName = "AC-36: finishes the read of a new key when the caller that started it gives up", Timeout = 60_000)]
    public async Task Should_AcceptTheNewKey_When_TheCallerThatStartedTheReadGivesUp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using var scenario = new KeyRefreshScenario();
        var options = new TokenValidatorOptions();
        scenario.Configure(options);
        var validator = new TokenValidator(options, scenario.Clock);
        (await validator.CheckAsync(scenario.LongToken(scenario.K1), ct)).IsValid.Should().BeTrue("the key set holds k1");

        scenario.MoveTo(TimeSpan.FromMinutes(10));
        TestKey k2 = scenario.CreateKey("k2");
        scenario.Issuer.Publish(scenario.K1, k2);
        var gate = new TaskCompletionSource();
        scenario.Issuer.Gate = gate.Task;
        string token = scenario.LongToken(k2);
        using var givesUp = new CancellationTokenSource();
        Task<TokenCheckResult> canceled = validator.CheckAsync(token, givesUp.Token);
        await Task.WhenAny(canceled, scenario.Issuer.RequestWaits).WaitAsync(ct);
        Task<TokenCheckResult> patient = validator.CheckAsync(token, ct);
        await givesUp.CancelAsync();
        gate.SetResult();

        (await patient.WaitAsync(ct)).IsValid.Should().BeTrue("the read goes on for the caller that still waits");
        Func<Task> act = () => canceled;
        await act.Should().ThrowAsync<OperationCanceledException>();
    }
}
