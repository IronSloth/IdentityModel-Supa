using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-26: published keys are public only, for the encryption key.</summary>
[Trait("AC", "AC-26")]
public class PublishedEncryptionKeyTests
{
    private static readonly string[] s_privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

    /// <summary>The key written as a JWK holds no private part, and makes tokens that the key opens.</summary>
    [Fact(DisplayName = "AC-26 T-7 as a JWK: ECDH-ES+A256KW")]
    public async Task Should_HoldThePublicPartOnly_When_TheKeyIsWrittenAsAJwk()
    {
        using var key = DecryptionKey.Generate();

        string json = await key.ExportPublicJwkAsync(TestContext.Current.CancellationToken);

        await AssertPublicKeyWorksAsync(key, JsonElement.Parse(json));
    }

    /// <summary>The same holds in a key set, also beside a signing key.</summary>
    [Fact(DisplayName = "AC-26 T-7 as a key set: ECDH-ES+A256KW")]
    public async Task Should_HoldThePublicPartOnly_When_TheKeyIsWrittenAsAKeySet()
    {
        using var signingKey = SigningKey.Generate();
        using var key = DecryptionKey.Generate();

        string json = await TokenKey.ExportPublicKeySetAsync([signingKey, key], TestContext.Current.CancellationToken);

        var keySet = JsonElement.Parse(json);
        MemberNames(keySet).Should().NotIntersectWith(s_privateMembers);
        JsonElement[] keys = [.. keySet.GetProperty("keys").EnumerateArray()];
        keys.Select(jwk => TestToken.ReadText(jwk, "alg")).Should().Equal("ES384", TestEnvelope.HouseAlgorithm);
        await AssertPublicKeyWorksAsync(key, keys[1]);
    }

    /// <summary>A symmetric key can never become a decryption key, and so never a key for publishing.</summary>
    [Fact(DisplayName = "AC-26 T-7: refuses a key of kty oct for decryption")]
    public void Should_ThrowNamingTheAlgorithm_When_TheKeyIsSymmetric()
    {
        var symmetric = new JsonWebKey { Kty = "oct", Kid = "own", Alg = "A256KW", K = Base64UrlEncoder.Encode(new byte[32]) };

        Action act = () => DecryptionKey.FromJsonWebKey(symmetric).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().Contain("A256KW");
    }

    private static async Task AssertPublicKeyWorksAsync(DecryptionKey key, JsonElement jwk)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        MemberNames(jwk).Should().NotIntersectWith(s_privateMembers);
        TestToken.ReadText(jwk, "kid").Should().NotBeNullOrEmpty();
        MemberNames(jwk).Should().ContainSingle(name => name == "alg");
        TestToken.ReadText(jwk, "alg").Should().Be(TestEnvelope.HouseAlgorithm);
        TestToken.ReadText(jwk, "use").Should().Be("enc");

        await using var signed = new TokenScenario();
        using var signingKey = SigningKey.Generate();
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TokenScenario.Issuer, SigningKey = signingKey },
            signed.Clock);
        var options = new TokenValidatorOptions
        {
            Issuer = TokenScenario.Issuer,
            Audience = TokenScenario.Audience,
            IssuerKeys = { new JsonWebKey(await signingKey.ExportPublicJwkAsync(cancellationToken)) },
            DecryptionKeys = { key },
        };
        string token = await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            EncryptionKey.FromJsonWebKey(new JsonWebKey(jwk.GetRawText())),
            cancellationToken);

        TokenCheckResult result = await new TokenValidator(options, signed.Clock).CheckAsync(token, cancellationToken);

        result.Error.Should().BeNull("the private key opens a token for the published key");
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be(TokenScenario.Subject);
    }

    /// <summary>The names of all members, at any depth. A name that is there twice comes twice.</summary>
    private static IEnumerable<string> MemberNames(JsonElement json) => json.ValueKind switch
    {
        JsonValueKind.Object => json.EnumerateObject().SelectMany(member => MemberNames(member.Value).Prepend(member.Name)),
        JsonValueKind.Array => json.EnumerateArray().SelectMany(MemberNames),
        _ => [],
    };
}
