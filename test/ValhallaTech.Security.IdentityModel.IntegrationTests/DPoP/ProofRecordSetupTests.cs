using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>
/// AC-44: an API with DPoP on must say how it records proofs. E-1 and E-2: it says so once, and the shared record is there.
/// </summary>
public class ProofRecordSetupTests
{
    /// <summary>With neither choice, the app does not start, and the error names both.</summary>
    [Fact(DisplayName = "AC-44: neither a shared record nor the one-copy statement stops the start")]
    [Trait("AC", "AC-44")]
    public async Task Should_NotStart_When_TheApiDoesNotSayHowItRecordsProofs() =>
        await ShouldNotStartAsync(
            new DPoPOptions(),
            nameof(DPoPOptions.SharedProofRecord),
            nameof(DPoPOptions.RunsAsOneCopy));

    /// <summary>A shared record is enough.</summary>
    [Fact(DisplayName = "AC-44: starts with a shared record")]
    [Trait("AC", "AC-44")]
    public async Task Should_StartAndAcceptAGoodRequest_When_TheApiHasASharedRecord()
    {
        await using var scenario = new TokenScenario();
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions { SharedProofRecord = _ => new SharedRecord(scenario.Clock) });

        await api.ShouldAcceptGoodRequestAsync(new DPoPCaller(scenario));
    }

    /// <summary>The one-copy statement is enough, and proofs still work once.</summary>
    [Fact(DisplayName = "AC-44: starts with the one-copy statement and refuses the same request again")]
    [Trait("AC", "AC-44")]
    public async Task Should_StartAndAcceptAProofOnce_When_TheApiRunsAsOneCopy()
    {
        await using var scenario = new TokenScenario();
        await using DPoPApi api = await DPoPApi.StartWithAsync(scenario, new DPoPOptions { RunsAsOneCopy = true });
        DPoPRequest request = new DPoPCaller(scenario).GoodRequest();

        await api.ShouldAnswerAsync(request, DPoPAnswer.Accepted, "a good request");
        await api.ShouldAnswerAsync(request, DPoPAnswer.ProofRefused, "the same request again");
    }

    /// <summary>The library never picks one of two choices.</summary>
    [Fact(DisplayName = "E-1: both a shared record and the one-copy statement stop the start")]
    [Trait("AC", "E-1")]
    public async Task Should_NotStart_When_TheApiMakesBothChoices() =>
        await ShouldNotStartAsync(
            new DPoPOptions { SharedProofRecord = _ => new SharedRecord(TimeProvider.System), RunsAsOneCopy = true },
            nameof(DPoPOptions.SharedProofRecord),
            nameof(DPoPOptions.RunsAsOneCopy));

    /// <summary>A missing record is found at startup, and not with the first request.</summary>
    [Fact(DisplayName = "E-2: a shared record that is null stops the start")]
    [Trait("AC", "E-2")]
    public async Task Should_NotStart_When_TheSharedRecordIsNull() =>
        await ShouldNotStartAsync(
            new DPoPOptions { SharedProofRecord = _ => null! }, // The app's code can break the promise of the type.
            nameof(DPoPOptions.SharedProofRecord));

    private static async Task ShouldNotStartAsync(DPoPOptions dpop, params IEnumerable<string> words)
    {
        await using var scenario = new TokenScenario();

        Func<Task> act = async () =>
        {
            await using DPoPApi api = await DPoPApi.StartWithAsync(scenario, dpop);
        };

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().ContainAll(words);
    }
}
