using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-26: published keys are public only. The encryption key and the OpenBao key are not here.</summary>
[Trait("AC", "AC-26")]
public class PublishedKeyTests
{
    private static readonly string[] s_algorithms = ["ES384", "ES512", "ML-DSA-65", "ML-DSA-87"];
    private static readonly string[] s_privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

    /// <summary>One case per kind of key.</summary>
    public static IEnumerable<TheoryDataRow<string>> JwkRows => TestRows.Once("AC-26 T-7 as a JWK", s_algorithms);

    /// <summary>One case per kind of key.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeySetRows => TestRows.Once("AC-26 T-7 as a key set", s_algorithms);

    /// <summary>A key written as a JWK holds no private part, and checks a token of its private key.</summary>
    [Theory]
    [MemberData(nameof(JwkRows))]
    public async Task Should_HoldThePublicPartOnly_When_AKeyIsWrittenAsAJwk(string algorithm)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.CreateKey("own", algorithm);
        using var signingKey = key.ToSigningKey();

        string json = await signingKey.ExportPublicJwkAsync(TestContext.Current.CancellationToken);

        await AssertPublicKeyWorksAsync(scenario, key, JsonElement.Parse(json));
    }

    /// <summary>The same key in a key set holds no private part either, and checks the same token.</summary>
    [Theory]
    [MemberData(nameof(KeySetRows))]
    public async Task Should_HoldThePublicPartOnly_When_AKeyIsWrittenAsAKeySet(string algorithm)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.CreateKey("own", algorithm);
        using var signingKey = key.ToSigningKey();

        string json = await TokenKey.ExportPublicKeySetAsync([signingKey], TestContext.Current.CancellationToken);

        var keySet = JsonElement.Parse(json);
        MemberNames(keySet).Should().NotIntersectWith(s_privateMembers);
        JsonElement[] keys = [.. keySet.GetProperty("keys").EnumerateArray()];
        keys.Should().ContainSingle();
        await AssertPublicKeyWorksAsync(scenario, key, keys[0]);
    }

    /// <summary>A symmetric key can never become a key for publishing.</summary>
    [Fact(DisplayName = "AC-26 T-7: refuses a key of kty oct")]
    public void Should_ThrowNamingTheAlgorithm_When_TheKeyIsSymmetric()
    {
        var symmetric = new JsonWebKey { Kty = "oct", Kid = "own", Alg = "HS256", K = Base64UrlEncoder.Encode(new byte[64]) };

        Action act = () => SigningKey.FromJsonWebKey(symmetric).Dispose();

        act.Should().Throw<Exception>().Which.Message.Should().Contain("HS256");
    }

    private static async Task AssertPublicKeyWorksAsync(TokenScenario scenario, TestKey key, JsonElement jwk)
    {
        MemberNames(jwk).Should().NotIntersectWith(s_privateMembers);
        string? keyId = TestToken.ReadText(jwk, "kid");
        keyId.Should().NotBeNullOrEmpty();
        MemberNames(jwk).Should().ContainSingle(name => name == "alg");
        TestToken.ReadText(jwk, "alg").Should().Be(key.Algorithm);

        scenario.Issuers.Publish(TokenScenario.Issuer, JsonNode.Parse(jwk.GetRawText())!); // The text is not "null".
        TokenChecker checker = await scenario.StartAsync(Route.Direct, options =>
        {
            options.AllowES512 = true;
            options.AllowMLDsa = true;
        });
        string token = scenario.TokenFor(TokenScenario.Issuer, key).WithHeader("kid", keyId).SignedBy(key);
        await checker.ShouldAcceptAsync(token, "a token of the private key");
    }

    /// <summary>The names of all members, at any depth. A name that is there twice comes twice.</summary>
    private static IEnumerable<string> MemberNames(JsonElement json) => json.ValueKind switch
    {
        JsonValueKind.Object => json.EnumerateObject().SelectMany(member => MemberNames(member.Value).Prepend(member.Name)),
        JsonValueKind.Array => json.EnumerateArray().SelectMany(MemberNames),
        _ => [],
    };
}
