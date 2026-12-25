using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.OpenBao;

/// <summary>AC-26 and AC-27 for a key in OpenBao: its public part can be published, and its private part never comes out.</summary>
public class OpenBaoKeyExportTests(OpenBaoHost openBao)
{
    private static readonly string[] s_privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

    /// <summary>For each algorithm, OpenBao's name of the kind of key and of the hash.</summary>
    private static readonly Dictionary<string, (string Type, string? Hash)> s_kinds = new()
    {
        ["ES384"] = ("ecdsa-p384", "sha2-384"),
        ["ES512"] = ("ecdsa-p521", "sha2-512"),
        ["ML-DSA-65"] = ("mldsa-65", null),
        ["ML-DSA-87"] = ("mldsa-87", null),
    };

    /// <summary>One case per kind of key.</summary>
    public static IEnumerable<TheoryDataRow<string>> JwkRows => TestRows.Once("AC-26 T-7 OpenBao key as a JWK", s_kinds.Keys);

    /// <summary>One case per kind of key.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeySetRows =>
        TestRows.Once("AC-26 T-7 OpenBao key as a key set", s_kinds.Keys);

    /// <summary>A key written as a JWK holds no private part, and checks a token that OpenBao signed with it.</summary>
    [Theory]
    [MemberData(nameof(JwkRows))]
    [Trait("AC", "AC-26")]
    public async Task Should_HoldThePublicPartOnly_When_AnOpenBaoKeyIsWrittenAsAJwk(string algorithm)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        string name = $"jwk-{algorithm}";
        await server.CreateKeyAsync(name, s_kinds[algorithm].Type, cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);

        string json = await app.AddKey(name).ExportPublicJwkAsync(cancellationToken);

        await AssertPublicKeyWorksAsync(server, app, name, algorithm, JsonElement.Parse(json));
    }

    /// <summary>The same kind of key in a key set holds no private part either, and checks such a token.</summary>
    [Theory]
    [MemberData(nameof(KeySetRows))]
    [Trait("AC", "AC-26")]
    public async Task Should_HoldThePublicPartOnly_When_AnOpenBaoKeyIsWrittenAsAKeySet(string algorithm)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        string name = $"set-{algorithm}";
        await server.CreateKeyAsync(name, s_kinds[algorithm].Type, cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);

        string json = await TokenKey.ExportPublicKeySetAsync([app.AddKey(name)], cancellationToken);

        var keySet = JsonElement.Parse(json);
        MemberNames(keySet).Should().NotIntersectWith(s_privateMembers);
        JsonElement[] keys = [.. keySet.GetProperty("keys").EnumerateArray()];
        keys.Should().ContainSingle();
        await AssertPublicKeyWorksAsync(server, app, name, algorithm, keys[0]);
    }

    /// <summary>
    /// The named choice for the private part gives a clear error. Nothing but the library stops it here: OpenBao may give
    /// this key out, and the credential may do everything.
    /// </summary>
    [Fact(DisplayName = "AC-27: an OpenBao key gives a clear error and no private part")]
    [Trait("AC", "AC-27")]
    public async Task Should_ThrowNamingTheKey_When_ThePrivatePartOfAnOpenBaoKeyIsExported()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync("private-export", "ecdsa-p384", cancellationToken, isExportable: true);
        using var app = new OpenBaoApp(server.Address, server.RootToken);
        OpenBaoSigningKey key = app.AddKey("private-export");

        Func<Task> act = async () => await key.ExportPrivateJwkAsync(cancellationToken);

        await act.Should().ThrowAsync<NotSupportedException>().WithMessage("*private-export*");
        string publicJwk = await key.ExportPublicJwkAsync(cancellationToken);
        TestToken.ReadText(JsonElement.Parse(publicJwk), "kid").Should().NotBeNullOrEmpty("the key itself can be used");
    }

    private static async Task AssertPublicKeyWorksAsync(
        OpenBaoServer server,
        OpenBaoApp app,
        string name,
        string algorithm,
        JsonElement jwk)
    {
        MemberNames(jwk).Should().NotIntersectWith(s_privateMembers);
        TestToken.ReadText(jwk, "kid").Should().NotBeNullOrEmpty().And.Be(ThumbprintOf(jwk));
        MemberNames(jwk).Should().ContainSingle(member => member == "alg");
        TestToken.ReadText(jwk, "alg").Should().Be(algorithm);

        long now = app.Clock.GetUtcNow().ToUnixTimeSeconds();
        string content = new TestToken()
            .WithHeader("alg", algorithm)
            .WithHeader("kid", ThumbprintOf(jwk))
            .WithHeader("typ", "at+jwt")
            .WithClaim("iss", TokenScenario.Issuer)
            .WithClaim("aud", TokenScenario.Audience)
            .WithClaim("sub", TokenScenario.Subject)
            .WithClaim("iat", now)
            .WithClaim("exp", now + 600)
            .Unsigned()
            .TrimEnd('.');
        string signature = await server.SignAsync(
            name,
            s_kinds[algorithm].Hash,
            Encoding.ASCII.GetBytes(content),
            TestContext.Current.CancellationToken);
        await app.ShouldBeAcceptedAsync(
            $"{content}.{signature}",
            [JsonNode.Parse(jwk.GetRawText())!.AsObject()]); // The text is an object.
    }

    /// <summary>The RFC 7638 thumbprint of a public key. RFC 9964 says which members count for ML-DSA.</summary>
    private static string ThumbprintOf(JsonElement jwk)
    {
        string[] names = TestToken.ReadText(jwk, "kty") is "AKP" ? ["alg", "kty", "pub"] : ["crv", "kty", "x", "y"];
        string members = string.Join(',', names.Select(name => $"\"{name}\":\"{TestToken.ReadText(jwk, name)}\""));

        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes($"{{{members}}}")));
    }

    /// <summary>The names of all members, at any depth. A name that is there twice comes twice.</summary>
    private static IEnumerable<string> MemberNames(JsonElement json) => json.ValueKind switch
    {
        JsonValueKind.Object => json.EnumerateObject().SelectMany(member => MemberNames(member.Value).Prepend(member.Name)),
        JsonValueKind.Array => json.EnumerateArray().SelectMany(MemberNames),
        _ => [],
    };
}
