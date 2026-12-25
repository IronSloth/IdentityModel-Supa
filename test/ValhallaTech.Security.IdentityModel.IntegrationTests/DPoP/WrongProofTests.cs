using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-41: a wrong proof is refused. Each row changes one thing in a good request.</summary>
[Trait("AC", "AC-41")]
public class WrongProofTests(NodeHelper node)
{
    /// <summary>
    /// The request of each row. A row about an algorithm uses a caller whose key fits it, and whose token names that key, so
    /// only the algorithm is wrong.
    /// </summary>
    private static readonly Dictionary<string, Func<TokenScenario, DPoPRequest>> s_rows = new()
    {
        ["refuses htm POST"] = Changed(proof => proof.WithClaim("htm", "POST")),
        ["refuses a missing htm"] = Changed(proof => proof.WithClaim("htm", null)),
        ["refuses htu with another path"] = Changed(proof => proof.WithClaim("htu", "https://api.test/other")),
        ["refuses htu with another host"] = Changed(proof => proof.WithClaim("htu", "https://other.test/me")),
        ["refuses htu with http"] = Changed(proof => proof.WithClaim("htu", "http://api.test/me")),
        ["refuses a missing htu"] = Changed(proof => proof.WithClaim("htu", null)),
        ["refuses ath of another token"] = Changed(proof => proof.WithClaim("ath", DPoPCaller.Hash("another token"))),
        ["refuses a missing ath"] = Changed(proof => proof.WithClaim("ath", null)),
        ["refuses a proof signed by another key with the key of the caller in jwk"] = scenario =>
        {
            var caller = new DPoPCaller(scenario);
            string token = caller.BoundToken();

            return new DPoPRequest(
                $"DPoP {token}",
                caller.GoodProof(token).SignedBy(new DPoPCaller(scenario).Key));
        },
        ["refuses a missing jwk"] = Changed(proof => proof.WithHeader("jwk", null)),
        ["refuses jwk that also holds d (T-7)"] = scenario =>
        {
            var caller = new DPoPCaller(scenario);
            JsonObject jwk = caller.PublicJwk();
            jwk["d"] = caller.Key.PrivateJwk()["d"]!.DeepClone(); // A private JWK always has it.

            return caller.RequestWith(caller.BoundToken(), proof => proof.WithHeader("jwk", jwk));
        },
        ["refuses iat 61 seconds ago"] = IssuedAt(-61),
        ["refuses iat 61 seconds ahead"] = IssuedAt(61),
        ["refuses a missing iat"] = Changed(proof => proof.WithClaim("iat", null)),
        ["refuses iat that is the text now"] = Changed(proof => proof.WithClaim("iat", "now")),
        ["refuses a missing jti"] = Changed(proof => proof.WithClaim("jti", null)),
        ["refuses an empty jti"] = Changed(proof => proof.WithClaim("jti", string.Empty)),
        ["refuses typ JWT"] = Changed(proof => proof.WithHeader("typ", "JWT")),
        ["refuses a missing typ"] = Changed(proof => proof.WithHeader("typ", null)),
        ["refuses alg none"] = Signed((_, proof) => proof.WithHeader("alg", "none").Unsigned()),
        ["refuses alg HS256"] = Signed((caller, proof) => proof
            .WithHeader("alg", "HS256")
            .SignedBy(data => HMACSHA256.HashData(caller.Key.PublicDer(), data))),
        ["refuses alg ES256 with a P-256 key"] = scenario => new DPoPCaller(scenario, "ES256").GoodRequest(),
        ["refuses alg ES512 without that choice"] = scenario => new DPoPCaller(scenario, "ES512").GoodRequest(),
        ["refuses two DPoP headers"] = scenario =>
        {
            var caller = new DPoPCaller(scenario);
            string token = caller.BoundToken();
            StringValues otherProof = caller.RequestWith(token).Proofs;
            DPoPRequest request = caller.RequestWith(token);

            return request with { Proofs = StringValues.Concat(request.Proofs, otherProof) };
        },
        ["refuses an empty DPoP header"] = scenario =>
            new DPoPCaller(scenario).GoodRequest() with { Proofs = string.Empty },
        ["refuses a proof in JSON form"] = Signed((caller, proof) =>
        {
            string[] parts = proof.SignedBy(caller.Key).Split('.');

            return JsonSerializer.Serialize(new { payload = parts[1], @protected = parts[0], signature = parts[2] });
        }),
    };

    /// <summary>One case per change.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-41 T-16", s_rows.Keys);

    /// <summary>The API refuses the proof, and the endpoint does not run.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheProof_When_OneThingIsWrong(string row)
    {
        await using var scenario = new TokenScenario();
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        await api.ShouldAcceptGoodRequestAsync(new DPoPCaller(scenario));

        await api.ShouldAnswerAsync(s_rows[row](scenario), DPoPAnswer.ProofRefused, row);
    }

    /// <summary>
    /// A caller cannot use a token that names another caller's key. The proof is right in itself, so the answer is about the
    /// token, as in Figure 16 of RFC 9449.
    /// </summary>
    [Fact(DisplayName = "AC-41 T-16: refuses a proof signed by another key with that key in jwk")]
    public async Task Should_RefuseTheToken_When_ItNamesAnotherKeyThanTheProof()
    {
        await using var scenario = new TokenScenario();
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        await api.ShouldAcceptGoodRequestAsync(caller);

        DPoPRequest request = new DPoPCaller(scenario).RequestWith(caller.BoundToken());

        await api.ShouldAnswerAsync(request, DPoPAnswer.TokenRefused, "a good proof with the token of another caller");
    }

    /// <summary>
    /// The choice for ML-DSA is about tokens and never about proofs. The Node helper makes the proof, and shows first with
    /// ES384 that its proofs are accepted. It uses the real time, so the API does too.
    /// </summary>
    [Fact(DisplayName = "AC-41 T-16: refuses alg ML-DSA-65 also when the API made that choice")]
    public async Task Should_RefuseTheProof_When_ItIsSignedWithMLDsa()
    {
        await using var scenario = new TokenScenario();
        scenario.Clock.SetUtcNow(DateTimeOffset.UtcNow);
        await using DPoPApi api = await DPoPApi.StartWithAsync(
            scenario,
            new DPoPOptions { SharedProofRecord = _ => new SharedRecord(TimeProvider.System) },
            options => options.AllowMLDsa = true,
            hasRealClock: true);

        DPoPRequest good = await MakeInNodeAsync(new DPoPCaller(scenario), "ES384");
        await api.ShouldAnswerAsync(good, DPoPAnswer.Accepted, "a proof with ES384 as the control");
        DPoPRequest request = await MakeInNodeAsync(new DPoPCaller(scenario, "ML-DSA-65"), "ML-DSA-65");

        await api.ShouldAnswerAsync(request, DPoPAnswer.ProofRefused, "a proof with ML-DSA-65");
    }

    private static Func<TokenScenario, DPoPRequest> Changed(Action<TestToken> change) => scenario =>
    {
        var caller = new DPoPCaller(scenario);

        return caller.RequestWith(caller.BoundToken(), change);
    };

    private static Func<TokenScenario, DPoPRequest> IssuedAt(int seconds) => scenario =>
        Changed(proof => proof.WithClaim("iat", scenario.Clock.GetUtcNow().ToUnixTimeSeconds() + seconds))(scenario);

    private static Func<TokenScenario, DPoPRequest> Signed(Func<DPoPCaller, TestToken, string> write) => scenario =>
    {
        var caller = new DPoPCaller(scenario);
        string token = caller.BoundToken();

        return new DPoPRequest($"DPoP {token}", write(caller, caller.GoodProof(token)));
    };

    private async Task<DPoPRequest> MakeInNodeAsync(DPoPCaller caller, string algorithm)
    {
        string token = caller.BoundToken();
        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "proof",
                ["alg"] = algorithm,
                ["key"] = caller.Key.PrivateJwk(),
                ["htm"] = "GET",
                ["htu"] = DPoPCaller.Address,
                ["accessToken"] = token,
            },
            TestContext.Current.CancellationToken);
        answer.GetProperty("ok").GetBoolean().Should().BeTrue("the helper must make the proof, and answered {0}", answer);

        return new DPoPRequest($"DPoP {token}", answer.GetProperty("token").GetString());
    }
}
