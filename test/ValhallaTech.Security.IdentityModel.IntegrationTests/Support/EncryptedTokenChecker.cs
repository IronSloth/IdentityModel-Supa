using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Checks encrypted tokens by one route. In direct use, every token of 5 parts that does not open must give
/// <see cref="Refusal"/>.
/// </summary>
internal sealed class EncryptedTokenChecker : IAsyncDisposable
{
    /// <summary>The one message for every token of 5 parts that does not open.</summary>
    public const string Refusal = "The token could not be decrypted.";

    private readonly TokenValidator? _validator;
    private readonly TestApi? _api;

    private EncryptedTokenChecker(TokenValidator? validator, TestApi? api)
    {
        _validator = validator;
        _api = api;
    }

    /// <summary>Builds the validator or starts the test API. An error in the settings reaches the caller.</summary>
    /// <param name="route">The route.</param>
    /// <param name="configure">The settings, which are the same for both routes.</param>
    /// <param name="clock">The clock.</param>
    public static async Task<EncryptedTokenChecker> StartAsync(
        Route route,
        Action<TokenValidatorOptions> configure,
        TimeProvider clock)
    {
        if (route is Route.Api)
        {
            return new EncryptedTokenChecker(
                validator: null,
                await TestApi.StartAsync(configure, clock, afterSetup: null, TestContext.Current.CancellationToken));
        }

        var options = new TokenValidatorOptions();
        configure(options);

        return new EncryptedTokenChecker(new TokenValidator(options, clock), api: null);
    }

    /// <summary>Asserts that the token is accepted, and that the app learns its <c>sub</c>.</summary>
    /// <param name="token">A token of <see cref="TokenScenario.Subject"/>.</param>
    /// <param name="what">What the token is, for the message of a failure.</param>
    public async Task ShouldAcceptAsync(string token, string what)
    {
        if (_validator is null)
        {
            (await AskApiAsync(token)).Should().Be(ApiAnswer.Accepted, "this was sent: {0}", what);
            return;
        }

        TokenCheckResult result = await _validator.CheckAsync(token, TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue("this was checked: {0} (error: {1})", what, result.Error);
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be(TokenScenario.Subject);
    }

    /// <summary>
    /// Asserts that the token is refused, and that the app learns no claim. For a token of 5 parts that does not open:
    /// in direct use its message must be <see cref="Refusal"/>.
    /// </summary>
    /// <param name="token">Any text.</param>
    /// <param name="what">What the token is, for the message of a failure.</param>
    public Task ShouldRefuseAsync(string token, string what) =>
        AssertRefusedAsync(
            token,
            what,
            expectedError: token.Count(character => character == '.') == 4 ? Refusal : null);

    /// <summary>
    /// Asserts that a token which opens, but whose content is refused, gives no claim. Any message will do.
    /// </summary>
    /// <param name="token">An encrypted token that opens.</param>
    /// <param name="what">What the token is, for the message of a failure.</param>
    public Task ShouldRefuseTheContentAsync(string token, string what) =>
        AssertRefusedAsync(token, what, expectedError: null);

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _api?.DisposeAsync() ?? ValueTask.CompletedTask;

    // With no expected message, direct use only asks that there is one.
    private async Task AssertRefusedAsync(string token, string what, string? expectedError)
    {
        if (_validator is null)
        {
            (await AskApiAsync(token)).Should().Be(ApiAnswer.Refused, "this was sent: {0}", what);
            return;
        }

        TokenCheckResult result = await _validator.CheckAsync(token, TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse("this was checked: {0}", what);
        result.Identity.Should().BeNull();
        if (expectedError is null)
        {
            result.Error.Should().NotBeNullOrWhiteSpace();
        }
        else
        {
            result.Error.Should().Be(expectedError, "this was checked: {0}", what);
        }
    }

    // The API is set whenever the validator is not.
    private Task<ApiAnswer> AskApiAsync(string token) =>
        _api!.GetMeAsync($"Bearer {token}", TestContext.Current.CancellationToken);
}
