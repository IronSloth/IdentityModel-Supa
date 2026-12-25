using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-19: a bad sender key is refused before use.</summary>
[Trait("AC", "AC-19")]
public class SenderKeyTests
{
    /// <summary>The field prime of P-384, as FIPS 186-5 and SP 800-186 give it.</summary>
    private const string FieldPrime =
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

    /// <summary>The y coordinate of the point whose x is 0. An x equal to the prime would stand for the same point.</summary>
    private const string YWhereXIsZero =
        "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1";

    /// <summary>A key pair whose x starts with a zero byte, so that x also fits in 47 bytes.</summary>
    private static readonly ECParameters s_shortX = new()
    {
        Curve = ECCurve.NamedCurves.nistP384,
        D = Convert.FromHexString(
            "f9fd65192ca87c52162f9d089589936114d56f99e2f0205397de986fcb83d3b7a09154feb05a4bedb1b64a3024427e84"),
        Q =
        {
            X = Convert.FromHexString(
                "00c5fd35c9153dcdeb3342f856c5ded4d354b075ceec33c73e6c1e7e8fcc907e1b6e8330f7e228195b26b8c9516bc8ac"),
            Y = Convert.FromHexString(
                "350611db0cf5c617fe0199ad4bd45b1b4b6416cb47a3c8f9f45766c3c2bb6474c9605e22b5b66bab0642d13948c1c536"),
        },
    };

    /// <summary>How each row changes the right <c>epk</c> of a token. The key agreement itself stays right.</summary>
    private static readonly Dictionary<string, Func<JsonObject, JsonObject?>> s_rows = new()
    {
        ["refuses a valid P-256 point"] = _ => NewEpk(ECCurve.NamedCurves.nistP256, "P-256"),
        ["refuses a valid P-521 point"] = _ => NewEpk(ECCurve.NamedCurves.nistP521, "P-521"),
        ["refuses an OKP key with X25519"] = _ => new JsonObject
        {
            ["kty"] = "OKP",
            ["crv"] = "X25519",
            ["x"] = TestEnvelope.Encode(RandomNumberGenerator.GetBytes(32)),
        },
        ["refuses a point that is not on the curve"] = epk =>
        {
            byte[] y = ReadBytes(epk, "y");
            y[^1] ^= 1;

            return With(epk, "y", y);
        },
        ["refuses x = 0 and y = 0"] = epk => With(With(epk, "x", new byte[48]), "y", new byte[48]),
        ["refuses x equal to the field prime"] = epk =>
            With(With(epk, "x", Convert.FromHexString(FieldPrime)), "y", Convert.FromHexString(YWhereXIsZero)),
        ["refuses x of 47 bytes"] = epk => With(epk, "x", ReadBytes(epk, "x")[1..]),
        ["refuses a missing y"] = epk =>
        {
            epk.Remove("y");

            return epk;
        },
        ["refuses a missing epk"] = _ => null,
        ["refuses an epk with a private part"] = epk => With(epk, "d", s_shortX.D!), // Set above.
    };

    /// <summary>One case per <c>epk</c> and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-19 T-8", s_rows.Keys);

    /// <summary>
    /// The token is refused, and the API's key takes no part in a key agreement. The same token with its right <c>epk</c>
    /// is accepted.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseWithoutKeyAgreement_When_TheSenderKeyIsBad(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        await checker.ShouldAcceptAsync(MakeToken(scenario, epk => epk), "the token with its right epk");
        int before = scenario.ApiKey.Agreements;
        before.Should().BeGreaterThan(scenario.AgreementsWhenBuilt, "opening a token needs the API's key");

        await checker.ShouldRefuseAsync(MakeToken(scenario, s_rows[row]), row);

        (scenario.ApiKey.Agreements - before).Should().Be(0, "no key is derived from a bad epk");
    }

    private static string MakeToken(EncryptedScenario scenario, Func<JsonObject, JsonObject?> change)
    {
        var envelope = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            Sender = s_shortX,
            ChangeHeader = header =>
            {
                var epk = (JsonObject)header["epk"]!; // The house key wrap always writes it.
                header.Remove("epk");
                if (change(epk) is JsonObject changed)
                {
                    header["epk"] = changed;
                }
            },
        };

        return envelope.Seal(scenario.GoodToken());
    }

    private static JsonObject NewEpk(ECCurve curve, string name)
    {
        using var key = ECDiffieHellman.Create(curve);

        return TestEnvelope.WriteEpk(key.ExportParameters(includePrivateParameters: false).Q, name);
    }

    private static JsonObject With(JsonObject epk, string name, byte[] value)
    {
        epk[name] = TestEnvelope.Encode(value);

        return epk;
    }

    private static byte[] ReadBytes(JsonObject epk, string name) =>
        Base64Url.DecodeFromChars((string?)epk[name]);
}
