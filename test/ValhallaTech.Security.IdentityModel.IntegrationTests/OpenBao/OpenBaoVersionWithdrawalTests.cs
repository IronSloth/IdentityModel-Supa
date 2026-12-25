using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.OpenBao;

/// <summary>Tests with a real OpenBao which change there takes an old version of a key out of the published key set.</summary>
public class OpenBaoVersionWithdrawalTests(OpenBaoHost openBao)
{
    /// <summary>
    /// With a higher <c>min_decryption_version</c>, the set holds the new version only. An API with that set refuses a token
    /// of the old version, and the library signs with the new one, also when it still kept the old one.
    /// </summary>
    [Fact(DisplayName = "OpenBao withdrawal: min_decryption_version takes the old version out of the published set")]
    public async Task Should_PublishTheNewVersionOnly_When_TheMinDecryptionVersionIsRaised()
    {
        const string Name = "withdrawn-version";
        CancellationToken ct = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync(Name, "ecdsa-p384", ct);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        OpenBaoSigningKey publisher = app.AddKey(Name);
        TokenCreator creator = app.NewCreator(Name);
        string oldToken = await OpenBaoApp.MakeTokenAsync(creator);
        await server.RotateKeyAsync(Name, ct);
        JsonObject[] both = await PublishAsync(publisher);
        both.Should().HaveCount(2);
        await app.ShouldBeAcceptedAsync(oldToken, both);

        await ChangeAsync(server, HttpMethod.Post, $"{Name}/config", new JsonObject { ["min_decryption_version"] = 2 });

        JsonObject[] published = await PublishAsync(publisher);
        string newToken = await OpenBaoApp.MakeTokenAsync(creator);
        KeyIdsOf(published).Should().Equal(OpenBaoApp.KeyIdOf(newToken)).And.NotContain(OpenBaoApp.KeyIdOf(oldToken));
        await app.ShouldBeAcceptedAsync(newToken, published);
        (await CheckAsync(app, oldToken, published)).IsValid.Should().BeFalse();
    }

    /// <summary>
    /// The other changes leave the set as it is, so tokens of the old version still count. A soft delete only stops the
    /// key from signing.
    /// </summary>
    [Fact(DisplayName = "OpenBao withdrawal: min_encryption_version and a soft delete leave the published set as it is")]
    public async Task Should_PublishBothVersions_When_TheKeyIsChangedInAnotherWay()
    {
        const string Name = "not-withdrawn-version";
        CancellationToken ct = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync(Name, "ecdsa-p384", ct);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        OpenBaoSigningKey key = app.AddKey(Name);
        string oldToken = await OpenBaoApp.MakeTokenAsync(app.CreatorFor(key));
        await server.RotateKeyAsync(Name, ct);
        string?[] both = KeyIdsOf(await PublishAsync(key));
        both.Should().HaveCount(2).And.Contain(OpenBaoApp.KeyIdOf(oldToken));

        await server.RefuseVersionsBeforeAsync(Name, 2, ct);
        KeyIdsOf(await PublishAsync(key)).Should().BeEquivalentTo(both);

        await ChangeAsync(server, HttpMethod.Delete, $"{Name}/soft-delete");
        JsonObject[] published = await PublishAsync(key);
        KeyIdsOf(published).Should().BeEquivalentTo(both);
        await app.ShouldBeAcceptedAsync(oldToken, published);
        Func<Task> act = () => OpenBaoApp.MakeTokenAsync(app.CreatorFor(key));
        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage($"*{Name}*");
    }

    private static async Task<JsonObject[]> PublishAsync(OpenBaoSigningKey key) =>
        OpenBaoApp.KeysOf(await TokenKey.ExportPublicKeySetAsync([key], TestContext.Current.CancellationToken));

    private static string?[] KeyIdsOf(IEnumerable<JsonObject> keys) => [.. keys.Select(jwk => (string?)jwk["kid"])];

    /// <summary>Checks a token as an API does that gets these published keys and nothing else.</summary>
    private static async Task<TokenCheckResult> CheckAsync(OpenBaoApp app, string token, IEnumerable<JsonObject> publishedKeys)
    {
        using var issuers = new TestIssuers();
        foreach (JsonObject key in publishedKeys)
        {
            issuers.Publish(TokenScenario.Issuer, key);
        }

        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TokenScenario.Issuer,
                Audience = TokenScenario.Audience,
                BackchannelHttpHandler = issuers,
            },
            app.Clock);

        return await validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }

    /// <summary>Changes a key with the root token of the test's server.</summary>
    private static async Task ChangeAsync(OpenBaoServer server, HttpMethod method, string path, JsonObject? body = null)
    {
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        using var request = new HttpRequestMessage(
            method,
            new Uri(server.Address, $"/v1/{OpenBaoServer.DefaultMount}/keys/{path}"))
        {
            Content = body is null ? null : JsonContent.Create(body),
        };
        request.Headers.Add("X-Vault-Token", server.RootToken);
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        response.IsSuccessStatusCode.Should().BeTrue("OpenBao must take the change of {0}", path);
    }
}
