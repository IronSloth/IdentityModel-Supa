using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>
/// An API with DPoP on and a decryption key. The signed token inside names the caller's key, and the proof goes with the
/// encrypted token as it was sent (RFC 9449 section 4.2).
/// </summary>
public class EncryptedBoundTokenTests
{
    /// <summary>The answer when the request has no token with the DPoP scheme.</summary>
    private static readonly DPoPAnswer s_dpopNeeded = DPoPAnswer.Refused("DPoP algs=\"ES384\"");

    /// <summary>
    /// What each row sends after a good request with the same encrypted token was accepted, and the answer.
    /// </summary>
    private static readonly Dictionary<string, (Func<AcceptedRequest, DPoPRequest> Make, DPoPAnswer Answer)> s_rows = new()
    {
        ["refuses ath of the signed token inside"] = (
            first => first.Caller.RequestWith(
                first.Encrypted,
                proof => proof.WithClaim("ath", DPoPCaller.Hash(first.Signed))),
            DPoPAnswer.ProofRefused),
        ["refuses a proof of another key with that key in jwk"] = (
            first => new DPoPCaller(first.Scenario.Signed).RequestWith(first.Encrypted),
            DPoPAnswer.TokenRefused),
        ["refuses a proof signed by another key with the key of the caller in jwk"] = (
            first => first.Request with
            {
                Proofs = first.Caller.GoodProof(first.Encrypted).SignedBy(new DPoPCaller(first.Scenario.Signed).Key),
            },
            DPoPAnswer.ProofRefused),
        ["refuses a signed token inside that names no key"] = (
            first => first.Caller.RequestWith(first.Scenario.GoodEncryptedToken()),
            DPoPAnswer.TokenRefused),
        ["refuses the same proof again"] = (first => first.Request, DPoPAnswer.ProofRefused),
        ["refuses Bearer with a good proof"] = (
            first => first.Caller.RequestWith(first.Encrypted) with { Authorization = $"Bearer {first.Encrypted}" },
            s_dpopNeeded),
        ["refuses Bearer with no proof"] = (
            first => new DPoPRequest($"Bearer {first.Encrypted}", StringValues.Empty),
            s_dpopNeeded),
    };

    /// <summary>How each row makes an encrypted token that does not open.</summary>
    private static readonly Dictionary<string, Func<AcceptedRequest, string>> s_unopenedRows = new()
    {
        ["a changed encrypted key"] = first => WithOneBitChanged(first.Encrypted, 1),
        ["a changed ciphertext"] = first => WithOneBitChanged(first.Encrypted, 3),
        ["a changed tag"] = first => WithOneBitChanged(first.Encrypted, 4),
        ["another recipient"] = first =>
        {
            using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

            return new TestEnvelope(other, EncryptedScenario.KeyId).Seal(first.Signed);
        },
    };

    /// <summary>One case per request.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("DPoP with an encrypted token", s_rows.Keys);

    /// <summary>One case per encrypted token that does not open.</summary>
    public static IEnumerable<TheoryDataRow<string>> UnopenedRows =>
        TestRows.Once("DPoP with an encrypted token that does not open", s_unopenedRows.Keys);

    /// <summary>The proof's <c>ath</c> is the hash of all 5 parts of the encrypted token.</summary>
    [Fact(DisplayName = "DPoP with an encrypted token: accepts a good proof with ath of the whole encrypted token")]
    public async Task Should_AcceptTheRequest_When_TheProofGoesWithTheEncryptedToken()
    {
        await using var scenario = new EncryptedScenario();
        await using DPoPApi api = await StartAsync(scenario);
        var caller = new DPoPCaller(scenario.Signed);
        string encrypted = Seal(scenario, caller.BoundToken());
        encrypted.Split('.').Should().HaveCount(5);

        DPoPRequest request = caller.RequestWith(
            encrypted,
            proof => proof.WithClaim("ath", DPoPCaller.Hash(encrypted)));

        await api.ShouldAnswerAsync(request, DPoPAnswer.Accepted, "a bound token in an encrypted one with a good proof");
    }

    /// <summary>The same encrypted token is accepted first, so only the change of the row can be the reason.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheRequest_When_OneThingIsWrong(string row)
    {
        (Func<AcceptedRequest, DPoPRequest> make, DPoPAnswer expected) = s_rows[row];
        await using var scenario = new EncryptedScenario();
        await using DPoPApi api = await StartAsync(scenario);
        AcceptedRequest first = await SendGoodRequestAsync(api, scenario);

        await api.ShouldAnswerAsync(make(first), expected, row);
    }

    /// <summary>
    /// The answer says <c>invalid_token</c>, and its status, headers and body are those for a signed token with a wrong
    /// signature. Both requests have a good proof for the token that they send.
    /// </summary>
    [Theory]
    [MemberData(nameof(UnopenedRows))]
    public async Task Should_AnswerAsForARefusedSignedToken_When_TheTokenDoesNotOpen(string row)
    {
        await using var scenario = new EncryptedScenario();
        await using DPoPApi api = await StartAsync(scenario);
        AcceptedRequest first = await SendGoodRequestAsync(api, scenario);
        await api.ShouldAnswerAsync(
            first.Caller.RequestWith(first.Signed),
            DPoPAnswer.Accepted,
            "the signed token without encryption");
        DPoPRequest unopened = first.Caller.RequestWith(s_unopenedRows[row](first));
        DPoPRequest wrongSignature = first.Caller.RequestWith(WithOneBitChanged(first.Signed, 2));

        await api.ShouldAnswerAsync(unopened, DPoPAnswer.TokenRefused, row);
        await api.ShouldAnswerAsync(wrongSignature, DPoPAnswer.TokenRefused, "a signed token with a wrong signature");

        (await ReadWholeAnswerAsync(api, unopened)).Should().Be(await ReadWholeAnswerAsync(api, wrongSignature));
    }

    private static Task<DPoPApi> StartAsync(EncryptedScenario scenario) =>
        DPoPApi.StartAsync(scenario.Signed, configure: scenario.Configure);

    private static string Seal(EncryptedScenario scenario, string signed) =>
        new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId).Seal(signed);

    /// <summary>Shows that a bound token in an encrypted one is accepted with a good proof.</summary>
    private static async Task<AcceptedRequest> SendGoodRequestAsync(DPoPApi api, EncryptedScenario scenario)
    {
        var caller = new DPoPCaller(scenario.Signed);
        string signed = caller.BoundToken();
        string encrypted = Seal(scenario, signed);
        DPoPRequest request = caller.RequestWith(encrypted);
        await api.ShouldAnswerAsync(request, DPoPAnswer.Accepted, "the same encrypted token with a good proof");

        return new AcceptedRequest(scenario, caller, signed, encrypted, request);
    }

    private static string WithOneBitChanged(string token, int index)
    {
        string[] parts = token.Split('.');
        byte[] part = TestToken.ReadPart(token, index);
        part[0] ^= 1;
        parts[index] = TestEnvelope.Encode(part);

        return string.Join('.', parts);
    }

    /// <summary>Sends a request, and writes the status, every header but <c>Date</c>, and the body as one text.</summary>
    private static async Task<string> ReadWholeAnswerAsync(DPoPApi api, DPoPRequest request)
    {
        using var client = new HttpMessageInvoker(api.CreateHandler());
        using var message = new HttpRequestMessage(HttpMethod.Get, DPoPCaller.Address);
        message.Headers.TryAddWithoutValidation("Authorization", request.Authorization.ToString()).Should().BeTrue();
        message.Headers.TryAddWithoutValidation("DPoP", request.Proofs.ToString()).Should().BeTrue();

        using HttpResponseMessage response = await client.SendAsync(message, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        IEnumerable<string> headers = response.Headers.Concat(response.Content.Headers)
            .Where(header => !header.Key.Equals("Date", StringComparison.OrdinalIgnoreCase))
            .OrderBy(header => header.Key, StringComparer.Ordinal)
            .Select(header => $"{header.Key}: {string.Join(", ", header.Value)}");

        return $"{(int)response.StatusCode} [{string.Join(" | ", headers)}] {body}";
    }

    /// <summary>A request that was accepted, and what it was made from.</summary>
    /// <param name="Scenario">The issuer, the clock and the API's key.</param>
    /// <param name="Caller">The caller.</param>
    /// <param name="Signed">The signed token, which names the caller's key.</param>
    /// <param name="Encrypted">The encrypted token that holds it.</param>
    /// <param name="Request">The request. Its proof has been used.</param>
    private sealed record AcceptedRequest(
        EncryptedScenario Scenario,
        DPoPCaller Caller,
        string Signed,
        string Encrypted,
        DPoPRequest Request);
}
