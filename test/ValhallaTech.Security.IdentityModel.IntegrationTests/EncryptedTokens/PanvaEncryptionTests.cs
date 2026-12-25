using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-28: signed and encrypted tokens pass both ways with panva/jose.</summary>
[Trait("AC", "AC-28")]
public class PanvaEncryptionTests(NodeHelper node)
{
    /// <summary>panva/jose opens the library's token, and accepts the signed token inside.</summary>
    [Fact(DisplayName = "AC-28 the library makes and panva checks: ES384 then ECDH-ES+A256KW and A256GCM")]
    public async Task Should_BeAcceptedByPanva_When_TheLibraryMakesTheToken()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        ECParameters receiverParts = receiver.ExportParameters(includePrivateParameters: true);
        JsonObject publicJwk = WriteJwk(receiverParts);
        JsonObject privateJwk = WriteJwk(receiverParts);
        privateJwk["d"] = Base64Url.EncodeToString(receiverParts.D);
        using var signingKey = SigningKey.Generate();
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TokenScenario.Issuer, SigningKey = signingKey },
            scenario.Clock);

        string token = await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            EncryptionKey.FromJsonWebKey(new JsonWebKey(publicJwk.ToJsonString())),
            cancellationToken);

        JsonElement opened = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "decrypt",
                ["alg"] = TestEnvelope.HouseAlgorithm,
                ["enc"] = TestEnvelope.HouseEncryption,
                ["key"] = privateJwk,
                ["token"] = token,
            },
            cancellationToken);
        opened.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must open the token, and answered {0}", opened);
        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "verify",
                ["alg"] = "ES384",
                ["key"] = JsonNode.Parse(await signingKey.ExportPublicJwkAsync(cancellationToken)),
                ["token"] = opened.GetProperty("payload").GetString(),
                ["now"] = scenario.Clock.GetUtcNow().ToUnixTimeSeconds(),
            },
            cancellationToken);
        answer.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must accept the token, and answered {0}", answer);
        TestToken.ReadText(answer.GetProperty("claims"), "sub").Should().Be(TokenScenario.Subject);
    }

    /// <summary>The library accepts a token that panva/jose signed and encrypted, with the public JWK that it wrote.</summary>
    [Fact(DisplayName = "AC-28 panva makes and the library checks: ES384 then ECDH-ES+A256KW and A256GCM")]
    public async Task Should_AcceptTheToken_When_PanvaMakesIt()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        using var decryptionKey = DecryptionKey.Generate();
        var publicJwk = JsonElement.Parse(await decryptionKey.ExportPublicJwkAsync(cancellationToken));
        TestToken.ReadText(publicJwk, "alg").Should().Be(TestEnvelope.HouseAlgorithm, "panva/jose gets this key");
        TestToken token = scenario.GoodToken();

        JsonElement signed = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "sign",
                ["alg"] = "ES384",
                ["key"] = scenario.K1.PrivateJwk(),
                ["header"] = token.Header.DeepClone(),
                ["payload"] = token.Claims.ToJsonString(),
            },
            cancellationToken);
        signed.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must sign the token, and answered {0}", signed);
        JsonElement encrypted = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "encrypt",
                ["alg"] = TestEnvelope.HouseAlgorithm,
                ["enc"] = TestEnvelope.HouseEncryption,
                ["key"] = JsonNode.Parse(publicJwk.GetRawText()),
                ["header"] = new JsonObject { ["cty"] = "JWT", ["kid"] = TestToken.ReadText(publicJwk, "kid") },
                ["payload"] = signed.GetProperty("token").GetString(),
            },
            cancellationToken);
        encrypted.GetProperty("ok").GetBoolean()
            .Should().BeTrue("panva/jose must encrypt the token, and answered {0}", encrypted);

        await using EncryptedTokenChecker checker = await EncryptedTokenChecker.StartAsync(
            Route.Direct,
            options =>
            {
                scenario.Configure(options);
                options.DecryptionKeys.Add(decryptionKey);
            },
            scenario.Clock);
        await checker.ShouldAcceptAsync(
            encrypted.GetProperty("token").GetString()!, // A good answer always has it.
            "the token that panva/jose made");
    }

    // An exported key always has both coordinates.
    private static JsonObject WriteJwk(ECParameters key)
    {
        JsonObject jwk = TestEnvelope.WriteEpk(key.Q, "P-384");
        jwk["kid"] = "panva";
        jwk["alg"] = TestEnvelope.HouseAlgorithm;
        jwk["use"] = "enc";

        return jwk;
    }
}
