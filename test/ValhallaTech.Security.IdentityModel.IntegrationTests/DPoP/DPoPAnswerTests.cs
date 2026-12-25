using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>What an API with DPoP on tells the caller, and what it writes to the app's log.</summary>
public class DPoPAnswerTests
{
    /// <summary>The request of each row, whether the API allows ES512, and the whole answer.</summary>
    private static readonly Dictionary<string, (Func<DPoPCaller, DPoPRequest> Make, bool AllowES512, DPoPAnswer Answer)> s_rows =
        new()
        {
            ["no token"] = (
                _ => new DPoPRequest(StringValues.Empty, StringValues.Empty),
                false,
                DPoPAnswer.Refused("DPoP algs=\"ES384\"")),
            ["no token when the API allows ES512"] = (
                _ => new DPoPRequest(StringValues.Empty, StringValues.Empty),
                true,
                DPoPAnswer.Refused("DPoP algs=\"ES384 ES512\"")),
            ["a malformed token"] = (caller => caller.RequestWith("abc"), false, DPoPAnswer.TokenRefused),
            ["a malformed token when the API allows ES512"] = (
                caller => caller.RequestWith("abc"),
                true,
                DPoPAnswer.Refused("DPoP error=\"invalid_token\", algs=\"ES384 ES512\"")),
            ["no proof"] = (
                caller => caller.GoodRequest() with { Proofs = StringValues.Empty },
                false,
                DPoPAnswer.ProofRefused),
            ["no proof when the API allows ES512"] = (
                caller => caller.GoodRequest() with { Proofs = StringValues.Empty },
                true,
                DPoPAnswer.Refused("DPoP error=\"invalid_dpop_proof\", algs=\"ES384 ES512\"")),
            ["the scheme in lowercase"] = (
                caller =>
                {
                    string token = caller.BoundToken();

                    return caller.RequestWith(token) with { Authorization = $"dpop {token}" };
                },
                false,
                DPoPAnswer.Accepted),
        };

    /// <summary>What each row sends. Every request has a token and a proof.</summary>
    private static readonly Dictionary<string, Func<DPoPCaller, DPoPRequest>> s_logRows = new()
    {
        ["an accepted proof"] = caller => caller.GoodRequest(),
        ["a proof for another address"] = caller =>
            caller.RequestWith(caller.BoundToken(), proof => proof.WithClaim("htu", "https://other.test/me")),
        ["a proof without a key"] = caller =>
            caller.RequestWith(caller.BoundToken(), proof => proof.WithHeader("jwk", null)),
        ["a proof that is no proof"] = caller => caller.GoodRequest() with { Proofs = "not-a-proof" },
    };

    /// <summary>One case per kind of request.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("DPoP API answer", s_rows.Keys);

    /// <summary>One case per kind of request.</summary>
    public static IEnumerable<TheoryDataRow<string>> LogRows => TestRows.Once("DPoP API log", s_logRows.Keys);

    /// <summary>The answer names the scheme and its algorithms, and an error only when a token was sent.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_GiveTheWholeAnswer_When_ARequestIsSent(string row)
    {
        (Func<DPoPCaller, DPoPRequest> make, bool allowES512, DPoPAnswer expected) = s_rows[row];
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(
            scenario,
            configure: options => options.AllowES512 = allowES512);
        await api.ShouldAcceptGoodRequestAsync(caller);

        await api.ShouldAnswerAsync(make(caller), expected, row);
    }

    /// <summary>No event of the whole app, at any level, holds a part of the token or the proof.</summary>
    [Theory]
    [MemberData(nameof(LogRows))]
    public async Task Should_LogNoPartOfTheTokenOrTheProof_When_TheyAreChecked(string row)
    {
        await using var scenario = new TokenScenario();
        using var log = new LogCollector();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions { RunsAsOneCopy = true },
            addServices: log.AddTo);
        await api.ShouldAcceptGoodRequestAsync(caller);
        DPoPRequest request = s_logRows[row](caller);

        await api.SendAsync(request);

        string[] secrets =
        [
            .. request.Authorization.ToString()["DPoP ".Length..].Split('.'),
            .. request.Proofs.ToString().Split('.'),
            DPoPCaller.ThumbprintOf(caller.PublicJwk()),
            "https://other.test",
            TokenScenario.Subject,
        ];
        log.PackageEvents.Should().NotBeEmpty("the collector sees the events of the check");
        log.Events.Select(entry => entry.Text).Should().AllSatisfy(text => text.Should().NotContainAny(secrets));
    }
}
