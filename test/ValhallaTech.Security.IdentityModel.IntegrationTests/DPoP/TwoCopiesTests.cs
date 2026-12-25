using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-43: a proof works once across copies of an API.</summary>
[Trait("AC", "AC-43")]
public class TwoCopiesTests
{
    /// <summary>
    /// Both copies get each request at the same moment, and exactly one accepts it. The clock stands still and the record
    /// answers at once, so no time limit depends on the speed of the machine.
    /// </summary>
    [Fact(DisplayName = "AC-43: two copies accept each of 100 proofs once when both get it at the same moment")]
    public async Task Should_AcceptEachProofOnce_When_BothCopiesGetItTogether()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        var record = new SharedRecord(scenario.Clock);
        await using DPoPApi copy1 = await DPoPApi.StartAsync(scenario, record);
        await using DPoPApi copy2 = await DPoPApi.StartAsync(scenario, record);
        await copy1.ShouldAcceptGoodRequestAsync(caller);
        await copy2.ShouldAcceptGoodRequestAsync(caller);

        List<DPoPAnswer[]> pairs = [];
        for (int i = 0; i < 100; i++)
        {
            pairs.Add(await SendTogetherAsync(caller.GoodRequest(), copy1, copy2));
        }

        pairs.Should().HaveCount(100).And.AllSatisfy(
            pair => pair.OrderBy(answer => answer.Status).Should().Equal(DPoPAnswer.Accepted, DPoPAnswer.ProofRefused));
    }

    /// <summary>The second copy knows a proof that the first one accepted.</summary>
    [Fact(DisplayName = "AC-43: the second copy refuses a proof that the first copy accepted")]
    public async Task Should_RefuseTheProof_When_TheOtherCopyAcceptedIt()
    {
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        var record = new SharedRecord(scenario.Clock);
        await using DPoPApi copy1 = await DPoPApi.StartAsync(scenario, record);
        await using DPoPApi copy2 = await DPoPApi.StartAsync(scenario, record);
        await copy2.ShouldAcceptGoodRequestAsync(caller);
        DPoPRequest request = caller.GoodRequest();

        await copy1.ShouldAnswerAsync(request, DPoPAnswer.Accepted, "the proof to copy 1");
        await copy2.ShouldAnswerAsync(request, DPoPAnswer.ProofRefused, "the same proof to copy 2");
    }

    /// <summary>Sends one request to both copies. Two waiting tasks start together when the gate opens.</summary>
    private static async Task<DPoPAnswer[]> SendTogetherAsync(DPoPRequest request, DPoPApi copy1, DPoPApi copy2)
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<DPoPAnswer> SendAsync(DPoPApi copy)
        {
            await gate.Task;

            return await copy.SendAsync(request);
        }

        Task<DPoPAnswer>[] sending = [SendAsync(copy1), SendAsync(copy2)];
        gate.SetResult();

        return await Task.WhenAll(sending);
    }
}
