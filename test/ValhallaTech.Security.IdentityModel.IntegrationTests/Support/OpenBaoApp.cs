using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// An app that signs tokens with keys in OpenBao, with every named choice made. It also stands for the APIs that check
/// its tokens, which know nothing but the keys that the library publishes.
/// </summary>
/// <param name="address">The address of OpenBao, as the app has it in its settings.</param>
/// <param name="credential">The app's OpenBao token.</param>
internal sealed class OpenBaoApp(Uri address, string credential) : IDisposable
{
    private readonly List<OpenBaoSigningKey> _keys = [];

    /// <summary>The app's clock. It moves only when the test moves it.</summary>
    public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The OpenBao token that the app gives to the library from now on.</summary>
    public string Credential { get; set; } = credential;

    /// <summary>Sets up an app with its own credential for a server.</summary>
    public static async Task<OpenBaoApp> CreateAsync(OpenBaoServer server) =>
        new(server.Address, await server.CreateAppTokenAsync(TestContext.Current.CancellationToken));

    /// <summary>Reads the <c>kid</c> of a token.</summary>
    public static string? KeyIdOf(string token) => TestToken.ReadText(TestToken.ReadHeader(token), "kid");

    /// <summary>Reads the <c>alg</c> of a token.</summary>
    public static string? AlgorithmOf(string token) => TestToken.ReadText(TestToken.ReadHeader(token), "alg");

    /// <summary>Reads the keys of a key set.</summary>
    public static JsonObject[] KeysOf(string keySet) =>
        [.. JsonNode.Parse(keySet)!["keys"]!.AsArray().Select(key => key!.AsObject())]; // The library always writes keys.

    /// <summary>Makes the library's object for a key. The app disposes it.</summary>
    public OpenBaoSigningKey AddKey(string name, string mount = OpenBaoServer.DefaultMount)
    {
        var key = new OpenBaoSigningKey(
            new OpenBaoOptions
            {
                Address = address,
                KeyName = name,
                MountPath = mount,
                GetToken = _ => ValueTask.FromResult(Credential),
            },
            Clock);
        _keys.Add(key);

        return key;
    }

    /// <summary>Makes a creator that signs with a key.</summary>
    public TokenCreator CreatorFor(SigningKey key) => new(
        new TokenCreatorOptions
        {
            Issuer = TokenScenario.Issuer,
            SigningKey = key,
            AllowES512 = true,
            AllowMLDsa = true,
        },
        Clock);

    /// <summary>Makes a creator that signs with a key that the library has not read yet.</summary>
    public TokenCreator NewCreator(string keyName) => CreatorFor(AddKey(keyName));

    /// <summary>Asserts that the library accepts a token when an API gets these published keys and nothing else.</summary>
    public async Task ShouldBeAcceptedAsync(string token, IEnumerable<JsonObject> publishedKeys)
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
                AllowES512 = true,
                AllowMLDsa = true,
                BackchannelHttpHandler = issuers,
            },
            Clock);

        TokenCheckResult result = await validator.CheckAsync(token, TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue("the library must accept the token of {0} (error: {1})", AlgorithmOf(token), result.Error);
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be(TokenScenario.Subject);
    }

    /// <summary>Asserts that panva/jose accepts a token with the one published key that has its <c>kid</c>.</summary>
    public async Task ShouldBeAcceptedByPanvaAsync(NodeHelper node, string token, IEnumerable<JsonObject> publishedKeys)
    {
        JsonObject key = publishedKeys.Should().ContainSingle(key => (string?)key["kid"] == KeyIdOf(token)).Which;

        JsonElement answer = await node.AskAsync(
            new JsonObject
            {
                ["op"] = "verify",
                ["alg"] = AlgorithmOf(token),
                ["key"] = key.DeepClone(),
                ["token"] = token,
                ["now"] = Clock.GetUtcNow().ToUnixTimeSeconds(),
            },
            TestContext.Current.CancellationToken);

        answer.GetProperty("ok").GetBoolean().Should().BeTrue("panva/jose must accept the token, and answered {0}", answer);
        TestToken.ReadText(answer.GetProperty("claims"), "sub").Should().Be(TokenScenario.Subject);
    }

    /// <summary>Makes the token of <see cref="TokenScenario.Subject"/>.</summary>
    public static Task<string> MakeTokenAsync(TokenCreator creator) =>
        MakeTokenUntilCanceledAsync(creator, TestContext.Current.CancellationToken);

    /// <summary>Makes the same token, and lets the test cancel that.</summary>
    public static Task<string> MakeTokenUntilCanceledAsync(TokenCreator creator, CancellationToken cancellationToken) =>
        creator.CreateSignedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            cancellationToken);

    /// <inheritdoc/>
    public void Dispose() => _keys.ForEach(key => key.Dispose());
}
