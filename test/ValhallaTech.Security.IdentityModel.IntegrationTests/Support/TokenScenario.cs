using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.Extensions.Time.Testing;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// What one test starts from: a clock, the test issuer with its key <c>k1</c>, and the good token. Each test makes its own,
/// so tests share nothing.
/// </summary>
internal sealed class TokenScenario : IAsyncDisposable
{
    /// <summary>The test issuer.</summary>
    public const string Issuer = "https://issuer.test";

    /// <summary>The test API, as tokens name it.</summary>
    public const string Audience = "https://api.test";

    /// <summary>The user in every good token.</summary>
    public const string Subject = "user-1";

    private readonly List<TestKey> _keys = [];
    private readonly List<TokenChecker> _checkers = [];

    /// <summary>Makes <c>k1</c> and publishes it.</summary>
    public TokenScenario() => K1 = PublishKey(Issuer, "k1", "ES384");

    /// <summary>The test clock. It moves only when the test moves it.</summary>
    public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The web sites of the issuers.</summary>
    public TestIssuers Issuers { get; } = new();

    /// <summary>The test issuer's key.</summary>
    public TestKey K1 { get; }

    /// <summary>Makes a key that nobody published.</summary>
    public TestKey CreateKey(string id, string algorithm, int rsaBits = 3072)
    {
        var key = TestKey.Create(id, algorithm, rsaBits);
        _keys.Add(key);

        return key;
    }

    /// <summary>Makes a key that an issuer publishes.</summary>
    public TestKey PublishKey(string issuer, string id, string algorithm, int rsaBits = 3072)
    {
        TestKey key = CreateKey(id, algorithm, rsaBits);
        Issuers.Publish(issuer, key.PublicJwk());

        return key;
    }

    /// <summary>The good token, not signed yet.</summary>
    public TestToken GoodToken() => TokenFor(Issuer, K1);

    /// <summary>A token like the good one, for another issuer or key, not signed yet.</summary>
    public TestToken TokenFor(string issuer, TestKey key)
    {
        long now = Clock.GetUtcNow().ToUnixTimeSeconds();

        return new TestToken()
            .WithHeader("alg", key.Algorithm)
            .WithHeader("kid", key.Id)
            .WithHeader("typ", "at+jwt")
            .WithClaim("iss", issuer)
            .WithClaim("aud", Audience)
            .WithClaim("sub", Subject)
            .WithClaim("iat", now)
            .WithClaim("exp", now + 600);
    }

    /// <summary>The settings of the test API: the issuer, the audience, and the way to the issuers' web sites.</summary>
    public void Configure(TokenValidatorOptions options)
    {
        options.Issuer = Issuer;
        options.Audience = Audience;
        options.BackchannelHttpHandler = Issuers;
    }

    /// <summary>Starts a checker, and shows with the good token that its setup works.</summary>
    /// <param name="route">The route.</param>
    /// <param name="configure">Changes the settings of the test API, or null.</param>
    public async Task<TokenChecker> StartAsync(Route route, Action<TokenValidatorOptions>? configure = null)
    {
        TokenChecker checker = await TokenChecker.StartAsync(route, Configure + configure, Clock);
        _checkers.Add(checker);
        await checker.ShouldAcceptAsync(GoodToken().SignedBy(K1), "the good token as the control");

        return checker;
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (TokenChecker checker in _checkers)
        {
            await checker.DisposeAsync();
        }

        _keys.ForEach(key => key.Dispose());
        Issuers.Dispose();
    }
}
