using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// A <see cref="TokenScenario"/> whose issuer changes while the app runs. The issuer publishes <c>k1</c> at first. Times
/// count from the start of the test.
/// </summary>
internal sealed class KeyRefreshScenario : IAsyncDisposable
{
    private readonly TokenScenario _tokens = new();
    private readonly DateTimeOffset _start;

    /// <summary>Publishes <c>k1</c>.</summary>
    public KeyRefreshScenario()
    {
        _start = _tokens.Clock.GetUtcNow();
        Issuer.Publish(K1);
    }

    /// <summary>The web site of the issuer.</summary>
    public ChangingIssuer Issuer { get; } = new();

    /// <summary>The key that the issuer publishes at first.</summary>
    public TestKey K1 => _tokens.K1;

    /// <summary>The app's clock.</summary>
    public TimeProvider Clock => _tokens.Clock;

    /// <summary>Makes a key that the issuer does not publish yet.</summary>
    public TestKey CreateKey(string id) => _tokens.CreateKey(id, "ES384");

    /// <summary>Makes a good token that lasts 3 hours from now.</summary>
    /// <param name="key">The key that signs it.</param>
    /// <param name="keyId">Another key ID for the header, or null for the ID of the key.</param>
    public string LongToken(TestKey key, string? keyId = null) => _tokens
        .TokenFor(TokenScenario.Issuer, key)
        .WithHeader("kid", keyId ?? key.Id)
        .WithClaim("exp", Clock.GetUtcNow().AddHours(3).ToUnixTimeSeconds())
        .SignedBy(key);

    /// <summary>The settings of the test API, with the way to this issuer.</summary>
    public void Configure(TokenValidatorOptions options)
    {
        _tokens.Configure(options);
        options.BackchannelHttpHandler = Issuer;
    }

    /// <summary>Moves the clock to a time, counted from the start of the test.</summary>
    public void MoveTo(TimeSpan time) => _tokens.Clock.SetUtcNow(_start + time);

    /// <summary>
    /// Waits for a check. When a request to the issuer waits meanwhile, the clock moves 10 seconds, which is the longest time
    /// that a read may take.
    /// </summary>
    /// <param name="check">The check.</param>
    /// <param name="cancellationToken">Ends the wait, and not the check.</param>
    public async Task FinishAsync(Task check, CancellationToken cancellationToken)
    {
        await Task.WhenAny(check, Issuer.RequestWaits).WaitAsync(cancellationToken);
        if (!check.IsCompleted)
        {
            _tokens.Clock.Advance(TimeSpan.FromSeconds(10));
        }

        await check.WaitAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _tokens.DisposeAsync();
        Issuer.Dispose();
    }
}
