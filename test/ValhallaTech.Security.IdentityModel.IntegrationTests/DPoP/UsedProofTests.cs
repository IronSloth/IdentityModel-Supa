using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>AC-42: a proof works once.</summary>
[Trait("AC", "AC-42")]
public class UsedProofTests
{
    /// <summary>Half of a P-384 signature, in bytes.</summary>
    private const int HalfLength = 48;

    private const string FixedId = "the-same-jti";

    /// <summary>The number of points on P-384, from FIPS 186.</summary>
    private static readonly BigInteger s_order = BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        NumberStyles.HexNumber,
        CultureInfo.InvariantCulture);

    /// <summary>
    /// How far ahead the first proof's <c>iat</c> is, how many seconds later the second use comes, and what it sends.
    /// </summary>
    private static readonly Dictionary<string, (int Ahead, int Later, Func<DPoPCaller, DPoPRequest, DPoPRequest> Again)> s_rows =
        new()
        {
            ["refuses the same request at once"] = (0, 0, (_, first) => first),
            ["refuses the same request 30 seconds later"] = (0, 30, (_, first) => first),
            ["refuses a proof from 59 seconds ahead 117 seconds later"] = (59, 117, (_, first) => first),
            ["refuses the same proof with the other form of its signature"] = (0, 0, WithOtherSignature),
            ["refuses a new proof from the same key with the same jti and a new iat"] = (0, 1, (caller, first) =>
                caller.RequestWith(TokenOf(first), proof => proof.WithClaim("jti", FixedId))),
        };

    /// <summary>One case per second use.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-42 T-16", s_rows.Keys);

    /// <summary>The first use is accepted, and the second is refused.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheSecondUse_When_AProofWasAccepted(string row)
    {
        (int ahead, int later, Func<DPoPCaller, DPoPRequest, DPoPRequest> again) = s_rows[row];
        await using var scenario = new TokenScenario();
        var caller = new DPoPCaller(scenario);
        await using DPoPApi api = await DPoPApi.StartAsync(scenario);
        long issuedAt = scenario.Clock.GetUtcNow().ToUnixTimeSeconds() + ahead;
        DPoPRequest first = caller.RequestWith(
            caller.BoundToken(),
            proof => proof.WithClaim("jti", FixedId).WithClaim("iat", issuedAt));

        await api.ShouldAnswerAsync(first, DPoPAnswer.Accepted, "the first use");
        scenario.Clock.Advance(TimeSpan.FromSeconds(later));
        DPoPRequest second = again(caller, first);

        await api.ShouldAnswerAsync(second, DPoPAnswer.ProofRefused, "the second use");
    }

    private static string TokenOf(DPoPRequest request) => request.Authorization.ToString()["DPoP ".Length..];

    /// <summary>
    /// Writes the proof's signature in its other form: every ECDSA signature <c>(r, s)</c> is also right as <c>(r, n - s)</c>.
    /// </summary>
    private static DPoPRequest WithOtherSignature(DPoPCaller caller, DPoPRequest first)
    {
        string proof = first.Proofs.ToString();
        string content = proof[..proof.LastIndexOf('.')];
        byte[] signature = TestToken.ReadPart(proof, 2);
        var s = new BigInteger(signature.AsSpan(HalfLength), isUnsigned: true, isBigEndian: true);
        byte[] other = (s_order - s).ToByteArray(isUnsigned: true, isBigEndian: true);
        Span<byte> target = signature.AsSpan(HalfLength);
        target.Clear();
        other.CopyTo(target[(HalfLength - other.Length)..]);

        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(caller.Key.PublicDer(), out _);
        key.VerifyData(Encoding.ASCII.GetBytes(content), signature, HashAlgorithmName.SHA384)
            .Should().BeTrue("the other form is a right signature too");

        return first with { Proofs = $"{content}.{Base64Url.EncodeToString(signature)}" };
    }
}
