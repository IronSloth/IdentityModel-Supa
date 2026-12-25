using System;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.OpenBao;

/// <summary>
/// Tests decision AD-11 with a real OpenBao: how long the library keeps what it knows about a key, what it publishes after
/// a rotation, and where it sends its requests.
/// </summary>
public class OpenBaoKeyVersionTests(OpenBaoHost openBao)
{
    /// <summary>A key's details are kept for 5 minutes, so a new version signs after that time and not before.</summary>
    [Fact(DisplayName = "OpenBao key: keeps the version that signs for 5 minutes and no longer")]
    public async Task Should_SignWithTheKeptVersion_When_FiveMinutesHaveNotPassed()
    {
        (OpenBaoServer server, OpenBaoApp app) = await SetUpAsync("kept-version");
        using OpenBaoApp disposedAtTheEnd = app;
        TokenCreator creator = app.NewCreator("kept-version");
        string? first = OpenBaoApp.KeyIdOf(await OpenBaoApp.MakeTokenAsync(creator));
        first.Should().NotBeNullOrEmpty();
        await server.RotateKeyAsync("kept-version", TestContext.Current.CancellationToken);

        app.Clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
        string? justBefore = OpenBaoApp.KeyIdOf(await OpenBaoApp.MakeTokenAsync(creator));
        app.Clock.Advance(TimeSpan.FromSeconds(1));
        string? after = OpenBaoApp.KeyIdOf(await OpenBaoApp.MakeTokenAsync(creator));

        justBefore.Should().Be(first);
        after.Should().NotBeNullOrEmpty().And.NotBe(first);
    }

    /// <summary>When OpenBao refuses the kept version, the library reads the key again, and the new version signs.</summary>
    [Fact(DisplayName = "OpenBao key: reads the key again when OpenBao refuses the kept version")]
    public async Task Should_SignWithTheNewVersion_When_OpenBaoRefusesTheKeptOne()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        (OpenBaoServer server, OpenBaoApp app) = await SetUpAsync("refused-version");
        using OpenBaoApp disposedAtTheEnd = app;
        OpenBaoSigningKey key = app.AddKey("refused-version");
        TokenCreator creator = app.CreatorFor(key);
        string? first = OpenBaoApp.KeyIdOf(await OpenBaoApp.MakeTokenAsync(creator));
        first.Should().NotBeNullOrEmpty();
        await server.RotateKeyAsync("refused-version", cancellationToken);
        await server.RefuseVersionsBeforeAsync("refused-version", 2, cancellationToken);

        string token = await OpenBaoApp.MakeTokenAsync(creator);

        OpenBaoApp.KeyIdOf(token).Should().NotBeNullOrEmpty().And.NotBe(first);
        await app.ShouldBeAcceptedAsync(
            token,
            OpenBaoApp.KeysOf(await TokenKey.ExportPublicKeySetAsync([key], cancellationToken)));
    }

    /// <summary>
    /// A key set is read fresh each time and holds every version. A single exported key is the latest version.
    /// </summary>
    [Fact(DisplayName = "OpenBao key: publishes every version and reads them fresh each time")]
    public async Task Should_PublishBothVersions_When_TheKeyWasRotatedAMomentAgo()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        (OpenBaoServer server, OpenBaoApp app) = await SetUpAsync("published-versions");
        using OpenBaoApp disposedAtTheEnd = app;
        OpenBaoSigningKey key = app.AddKey("published-versions");
        string?[] before = await PublishedKeyIdsAsync();
        before.Should().ContainSingle().Which.Should().NotBeNullOrEmpty();
        await server.RotateKeyAsync("published-versions", cancellationToken);

        string?[] after = await PublishedKeyIdsAsync();
        string? latest = TestToken.ReadText(JsonElement.Parse(await key.ExportPublicJwkAsync(cancellationToken)), "kid");

        after.Should().HaveCount(2).And.OnlyHaveUniqueItems().And.Contain(before);
        latest.Should().NotBe(before[0]).And.BeOneOf(after);

        async Task<string?[]> PublishedKeyIdsAsync() =>
        [
            .. OpenBaoApp.KeysOf(await TokenKey.ExportPublicKeySetAsync([key], cancellationToken))
                .Select(jwk => (string?)jwk["kid"]),
        ];
    }

    /// <summary>The key is looked up in the secrets engine that the app names, also when its path has several parts.</summary>
    [Fact(DisplayName = "OpenBao key: uses the secrets engine that the app names")]
    public async Task Should_UseThatEngine_When_TheAppNamesAMountPath()
    {
        const string Mount = "team/signing";
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.MountTransitAsync(Mount, cancellationToken);
        await server.CreateKeyAsync("mounted", "ecdsa-p521", cancellationToken, Mount);
        await server.CreateKeyAsync("mounted", "ecdsa-p384", cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        OpenBaoSigningKey key = app.AddKey("mounted", Mount);

        string token = await OpenBaoApp.MakeTokenAsync(app.CreatorFor(key));

        OpenBaoApp.AlgorithmOf(token).Should().Be("ES512", "only the key at {0} is a P-521 key", Mount);
        JsonObject[] published = OpenBaoApp.KeysOf(await TokenKey.ExportPublicKeySetAsync([key], cancellationToken));
        await app.ShouldBeAcceptedAsync(token, published);
    }

    /// <summary>
    /// The library talks to the address in the settings only. An answer that points somewhere else is an error, and
    /// nothing is sent there.
    /// </summary>
    [Fact(DisplayName = "OpenBao key: sends nothing to another address when the answer is a redirect")]
    public async Task Should_NotFollowIt_When_TheAnswerIsARedirect()
    {
        int asked = 0;
        int followed = 0;
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        await using WebApplication site = builder.Build();
        site.Map("/v1/{**path}", () =>
        {
            Interlocked.Increment(ref asked);
            return Results.Redirect("/elsewhere", preserveMethod: true);
        });
        site.Map("/elsewhere", () => Interlocked.Increment(ref followed));
        await site.StartAsync(TestContext.Current.CancellationToken);
        using var app = new OpenBaoApp(new Uri(site.Urls.Single()), "s.CredentialForNoServer");

        Func<Task> act = () => OpenBaoApp.MakeTokenAsync(app.NewCreator("signer"));

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain("OpenBao");
        asked.Should().BePositive();
        followed.Should().Be(0);
    }

    private async Task<(OpenBaoServer Server, OpenBaoApp App)> SetUpAsync(string keyName)
    {
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync(keyName, "ecdsa-p384", TestContext.Current.CancellationToken);

        return (server, await OpenBaoApp.CreateAsync(server));
    }
}
