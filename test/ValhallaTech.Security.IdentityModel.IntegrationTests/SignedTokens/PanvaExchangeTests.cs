using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-28: signed tokens pass both ways with panva/jose. The encrypted row is not here.</summary>
[Trait("AC", "AC-28")]
public class PanvaExchangeTests(NodeHelper node)
{
    private static readonly string[] s_algorithms = ["ES384", "ES512", "ML-DSA-65", "ML-DSA-87"];

    /// <summary>One case per algorithm.</summary>
    public static IEnumerable<TheoryDataRow<string>> LibraryMakes =>
        TestRows.Once("AC-28 the library makes and panva checks", s_algorithms);

    /// <summary>One case per algorithm.</summary>
    public static IEnumerable<TheoryDataRow<string>> PanvaMakes =>
        TestRows.Once("AC-28 panva makes and the library checks", s_algorithms);

    /// <summary>panva/jose accepts the library's token with the public JWK that the library wrote.</summary>
    [Theory]
    [MemberData(nameof(LibraryMakes))]
    public async Task Should_BeAcceptedByPanva_When_TheLibraryMakesTheToken(string algorithm)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var key = SigningKey.Generate(algorithm);
        var creator = new TokenCreator(
            new TokenCreatorOptions
            {
                Issuer = TokenScenario.Issuer,
                SigningKey = key,
                AllowES512 = true,
                AllowMLDsa = true,
            },
            scenario.Clock);
        string token = await creator.CreateSignedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            cancellationToken);

        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "verify",
                ["alg"] = algorithm,
                ["key"] = JsonNode.Parse(await key.ExportPublicJwkAsync(cancellationToken)),
                ["token"] = token,
                ["now"] = scenario.Clock.GetUtcNow().ToUnixTimeSeconds(),
            },
            cancellationToken);

        answer.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must accept the token, and answered {0}", answer);
        TestToken.ReadText(answer.GetProperty("claims"), "sub").Should().Be(TokenScenario.Subject);
    }

    /// <summary>The library accepts panva/jose's token with the public JWK of its key.</summary>
    [Theory]
    [MemberData(nameof(PanvaMakes))]
    public async Task Should_AcceptTheToken_When_PanvaMakesIt(string algorithm)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(TokenScenario.Issuer, "panva", algorithm);
        TestToken token = scenario.TokenFor(TokenScenario.Issuer, key);
        TokenChecker checker = await scenario.StartAsync(Route.Direct, options =>
        {
            options.AllowES512 = algorithm is "ES512";
            options.AllowMLDsa = algorithm is "ML-DSA-65" or "ML-DSA-87";
        });

        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "sign",
                ["alg"] = algorithm,
                ["key"] = key.PrivateJwk(),
                ["header"] = token.Header.DeepClone(),
                ["payload"] = token.Claims.ToJsonString(),
            },
            TestContext.Current.CancellationToken);

        answer.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must sign the token, and answered {0}", answer);
        await checker.ShouldAcceptAsync(
            answer.GetProperty("token").GetString()!, // A good answer always has it.
            "the token that panva/jose made");
    }
}
