using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.OpenBao;

/// <summary>AC-31 and AC-32: keys in OpenBao sign house tokens, and never leave it.</summary>
public class OpenBaoSigningTests(OpenBaoHost openBao, NodeHelper node)
{
    private static readonly Version s_firstVersion = new(2, 7, 4);

    /// <summary>The name of each key, which is also OpenBao's name for its kind. The first one is rotated.</summary>
    private static readonly string[] s_keyNames = ["ecdsa-p384", "ecdsa-p521", "mldsa-65", "mldsa-87"];

    /// <summary>
    /// Four keys sign a token each. Then OpenBao rotates the P-384 key, and it signs again. The library and panva/jose
    /// accept all five with the keys that the library publishes.
    /// </summary>
    [Fact(DisplayName = "AC-31: tokens of all four kinds of key and of a rotated key are accepted by the library and by panva")]
    [Trait("AC", "AC-31")]
    public async Task Should_AcceptFiveOfFiveTokens_When_OpenBaoSignsAndRotatesAKey()
    {
        await using OpenBaoServer server = await openBao.StartServerAsync(TestContext.Current.CancellationToken);
        server.Version.Should().BeGreaterThanOrEqualTo(s_firstVersion);
        using OpenBaoApp app = await SetUpAsync(server);

        (string[] tokens, OpenBaoSigningKey[] keys) = await SignFiveTokensAsync(server, app);

        tokens.Select(OpenBaoApp.AlgorithmOf).Should().Equal("ES384", "ES512", "ML-DSA-65", "ML-DSA-87", "ES384");
        OpenBaoApp.KeyIdOf(tokens[4]).Should().NotBe(OpenBaoApp.KeyIdOf(tokens[0]), "OpenBao rotated the P-384 key");
        await ShouldAcceptAllAsync(app, tokens, keys);
    }

    /// <summary>
    /// The same run passes with a credential that may only sign and read keys, and OpenBao's audit file holds no other
    /// request of the app. The app's credential comes from outside the library, so it does not sign in either.
    /// </summary>
    [Fact(DisplayName = "AC-32: the audit file holds only requests to sign and to read a public key")]
    [Trait("AC", "AC-32")]
    public async Task Should_OnlySignAndReadKeys_When_OpenBaoRecordsEveryRequest()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        using OpenBaoApp app = await SetUpAsync(server);
        foreach (string name in s_keyNames)
        {
            (await server.ReadKeyAsync(name, cancellationToken)).GetProperty("exportable").GetBoolean().Should().BeFalse();
        }

        (string[] tokens, OpenBaoSigningKey[] keys) = await SignFiveTokensAsync(server, app);

        // This comes first: without these requests, "no other request" would say nothing.
        IReadOnlyList<AuditedRequest> requests = await ReadAppRequestsAsync(server);
        requests.Where(IsSign).Should().NotBeEmpty("the audit file must hold the app's requests to sign");
        requests.Where(IsReadKey).Should().NotBeEmpty("the audit file must hold the app's requests to read a key");

        await ShouldAcceptAllAsync(app, tokens, keys);
        requests = await ReadAppRequestsAsync(server);
        requests.Where(request => !IsSign(request) && !IsReadKey(request)).Should().BeEmpty();
        requests.Where(request => request.Path.Contains("export", StringComparison.OrdinalIgnoreCase)
            || request.Path.Contains("backup", StringComparison.OrdinalIgnoreCase)).Should().BeEmpty();
    }

    /// <summary>Makes the four keys, and an app whose credential may only sign and read keys.</summary>
    private static async Task<OpenBaoApp> SetUpAsync(OpenBaoServer server)
    {
        foreach (string name in s_keyNames)
        {
            await server.CreateKeyAsync(name, type: name, TestContext.Current.CancellationToken);
        }

        return await OpenBaoApp.CreateAsync(server);
    }

    private static async Task<(string[] Tokens, OpenBaoSigningKey[] Keys)> SignFiveTokensAsync(
        OpenBaoServer server,
        OpenBaoApp app)
    {
        OpenBaoSigningKey[] keys = [.. s_keyNames.Select(name => app.AddKey(name))];
        TokenCreator[] creators = [.. keys.Select(app.CreatorFor)];
        var tokens = new List<string>();
        foreach (TokenCreator creator in creators)
        {
            tokens.Add(await OpenBaoApp.MakeTokenAsync(creator));
        }

        await server.RotateKeyAsync(s_keyNames[0], TestContext.Current.CancellationToken);
        app.Clock.Advance(TimeSpan.FromMinutes(5));
        tokens.Add(await OpenBaoApp.MakeTokenAsync(creators[0]));

        return ([.. tokens], keys);
    }

    private static async Task<IReadOnlyList<AuditedRequest>> ReadAppRequestsAsync(OpenBaoServer server) =>
        [.. (await server.ReadAuditAsync(TestContext.Current.CancellationToken)).Where(request => !request.IsFromTheTests)];

    /// <summary>The path of a request to sign may end with the name of a hash.</summary>
    private static bool IsSign(AuditedRequest request) =>
        request.Operation == "update"
        && s_keyNames.Any(name => $"{request.Path}/".StartsWith($"transit/sign/{name}/", StringComparison.Ordinal));

    private static bool IsReadKey(AuditedRequest request) =>
        request.Operation == "read" && s_keyNames.Any(name => request.Path == $"transit/keys/{name}");

    private async Task ShouldAcceptAllAsync(OpenBaoApp app, string[] tokens, OpenBaoSigningKey[] keys)
    {
        JsonObject[] published = OpenBaoApp.KeysOf(
            await TokenKey.ExportPublicKeySetAsync(keys, TestContext.Current.CancellationToken));
        foreach (string token in tokens)
        {
            await app.ShouldBeAcceptedAsync(token, published);
            await app.ShouldBeAcceptedByPanvaAsync(node, token, published);
        }
    }
}
