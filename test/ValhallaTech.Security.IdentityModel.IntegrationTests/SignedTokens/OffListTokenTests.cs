using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-5: checking refuses unsigned tokens and algorithms off the house list.</summary>
[Trait("AC", "AC-5")]
public class OffListTokenTests(NodeHelper node)
{
    private static readonly Dictionary<string, Func<TokenScenario, string>> s_unsignedRows = new()
    {
        ["refuses alg none without a signature"] = scenario => scenario.GoodToken().WithHeader("alg", "none").Unsigned(),
        ["refuses alg None without a signature"] = scenario => scenario.GoodToken().WithHeader("alg", "None").Unsigned(),
        ["refuses alg NONE without a signature"] = scenario => scenario.GoodToken().WithHeader("alg", "NONE").Unsigned(),
        ["refuses alg noNE without a signature"] = scenario => scenario.GoodToken().WithHeader("alg", "noNE").Unsigned(),
        ["refuses alg none signed by k1"] =
            scenario => scenario.GoodToken().WithHeader("alg", "none").SignedBy(scenario.K1),
        ["refuses a missing alg signed by k1"] =
            scenario => scenario.GoodToken().WithHeader("alg", null).SignedBy(scenario.K1),
        ["refuses an empty alg signed by k1"] =
            scenario => scenario.GoodToken().WithHeader("alg", string.Empty).SignedBy(scenario.K1),
    };

    private static readonly Dictionary<string, Func<byte[], byte[], byte[]>> s_macs = new()
    {
        ["HS256"] = HMACSHA256.HashData,
        ["HS384"] = HMACSHA384.HashData,
        ["HS512"] = HMACSHA512.HashData,
    };

    private static readonly Dictionary<string, Func<TestKey, byte[]>> s_publicKeyForms = new()
    {
        ["PEM text"] = key => Encoding.ASCII.GetBytes(PemEncoding.WriteString("PUBLIC KEY", key.PublicDer())),
        ["DER bytes"] = key => key.PublicDer(),
        ["JWK JSON bytes"] = key => Encoding.UTF8.GetBytes(key.PublicJwk().ToJsonString()),
    };

    private static readonly Dictionary<string, (string Algorithm, string Form)> s_macRows = (
        from algorithm in s_macs.Keys
        from form in s_publicKeyForms.Keys
        select (algorithm, form)).ToDictionary(row => $"refuses {row.algorithm} keyed with the public key as {row.form}");

    /// <summary>The algorithm of each row, by row name. <c>es384</c> is the only one that <c>k1</c> signs.</summary>
    private static readonly Dictionary<string, string> s_offListRows = new[]
    {
        "ES256", "ES256K", "EdDSA", "Ed25519", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ML-DSA-44", "es384",
    }.ToDictionary(algorithm => $"refuses {algorithm}");

    /// <summary>One case per unsigned token and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> UnsignedRows =>
        TestRows.ForBothRoutes("AC-5 T-1", s_unsignedRows.Keys);

    /// <summary>One case per symmetric algorithm, form of the public key, and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> MacRows => TestRows.ForBothRoutes("AC-5 T-2", s_macRows.Keys);

    /// <summary>One case per algorithm off the list and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> OffListRows =>
        TestRows.ForBothRoutes("AC-5", s_offListRows.Keys);

    /// <summary>A token that names no algorithm is refused, with or without a signature.</summary>
    [Theory]
    [MemberData(nameof(UnsignedRows))]
    public async Task Should_RefuseTheToken_When_ItNamesNoAlgorithm(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route, AllowAll);

        await checker.ShouldRefuseAsync(s_unsignedRows[row](scenario), row);
    }

    /// <summary>The issuer's public key never works as the secret of a symmetric algorithm.</summary>
    [Theory]
    [MemberData(nameof(MacRows))]
    public async Task Should_RefuseTheToken_When_ThePublicKeyIsUsedAsASecret(string row, Route route)
    {
        (string algorithm, string form) = s_macRows[row];
        await using var scenario = new TokenScenario();
        byte[] secret = s_publicKeyForms[form](scenario.K1);
        string token = scenario.GoodToken()
            .WithHeader("alg", algorithm)
            .SignedBy(data => s_macs[algorithm](secret, data));
        TokenChecker checker = await scenario.StartAsync(route, AllowAll);

        await checker.ShouldRefuseAsync(token, row);
    }

    /// <summary>
    /// A correctly signed token with an algorithm off the list is refused, also when the issuer publishes its key. The
    /// good token is still accepted beside that key.
    /// </summary>
    [Theory]
    [MemberData(nameof(OffListRows))]
    public async Task Should_RefuseTheToken_When_ItsAlgorithmIsOffTheList(string row, Route route)
    {
        string algorithm = s_offListRows[row];
        await using var scenario = new TokenScenario();
        string token = algorithm switch
        {
            "es384" => scenario.GoodToken().WithHeader("alg", algorithm).SignedBy(scenario.K1),
            "EdDSA" or "Ed25519" => await MakeEd25519TokenAsync(scenario, algorithm),
            _ => MakeToken(scenario, algorithm),
        };
        TokenChecker checker = await scenario.StartAsync(route, AllowAll);

        await checker.ShouldRefuseAsync(token, row);
    }

    /// <summary>Makes every named choice except the outside provider.</summary>
    private static void AllowAll(TokenValidatorOptions options)
    {
        options.AllowES512 = true;
        options.AllowMLDsa = true;
    }

    private static string MakeToken(TokenScenario scenario, string algorithm)
    {
        TestKey key = scenario.PublishKey(TokenScenario.Issuer, "off-list", algorithm);

        return scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key);
    }

    /// <summary>.NET cannot sign with Ed25519, so Node does. The key is the example that RFC 8037 prints.</summary>
    private async Task<string> MakeEd25519TokenAsync(TokenScenario scenario, string algorithm)
    {
        var key = new JsonObject
        {
            ["kty"] = "OKP",
            ["crv"] = "Ed25519",
            ["x"] = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            ["kid"] = "off-list",
            ["alg"] = algorithm,
            ["use"] = "sig",
        };
        scenario.Issuers.Publish(TokenScenario.Issuer, key);
        key["d"] = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
        TestToken token = scenario.GoodToken().WithHeader("alg", algorithm).WithHeader("kid", "off-list");

        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "sign",
                ["alg"] = algorithm,
                ["key"] = key,
                ["header"] = token.Header.DeepClone(),
                ["payload"] = token.Claims.ToJsonString(),
            },
            TestContext.Current.CancellationToken);

        answer.GetProperty("ok").GetBoolean().Should().BeTrue("Node must sign the token, and answered {0}", answer);

        return answer.GetProperty("token").GetString()!; // A good answer always has it.
    }
}
