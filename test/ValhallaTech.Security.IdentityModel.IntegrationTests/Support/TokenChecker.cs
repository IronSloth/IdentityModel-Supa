using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>Checks tokens by one route, and asserts what "accepted" and "refused" mean there.</summary>
internal sealed class TokenChecker : IAsyncDisposable
{
    /// <summary>Sends one token to the API or to the validator, and asserts the result.</summary>
    private readonly Func<string, bool, string, Task> _check;
    private readonly TestApi? _api;

    private TokenChecker(TokenValidator validator) =>
        _check = (token, isAccepted, what) => CheckDirectlyAsync(validator, token, isAccepted, what);

    private TokenChecker(TestApi api)
    {
        _api = api;
        _check = (token, isAccepted, what) => CheckThroughApiAsync(api, token, isAccepted, what);
    }

    /// <summary>Builds the validator or starts the test API. An error in the settings reaches the caller.</summary>
    /// <param name="route">The route.</param>
    /// <param name="configure">The settings, which are the same for both routes.</param>
    /// <param name="clock">The clock, or null for the system clock.</param>
    public static async Task<TokenChecker> StartAsync(
        Route route,
        Action<TokenValidatorOptions> configure,
        TimeProvider? clock)
    {
        if (route is Route.Api)
        {
            return new TokenChecker(
                await TestApi.StartAsync(configure, clock, afterSetup: null, TestContext.Current.CancellationToken));
        }

        var options = new TokenValidatorOptions();
        configure(options);

        return new TokenChecker(new TokenValidator(options, clock));
    }

    /// <summary>Asserts that the token is accepted, and that the app learns its <c>sub</c>.</summary>
    /// <param name="token">A token of <see cref="TokenScenario.Subject"/>.</param>
    /// <param name="what">What the token is, for the message of a failure.</param>
    public Task ShouldAcceptAsync(string token, string what) => _check(token, true, what);

    /// <summary>Asserts that the token is refused, and that the app learns no claim.</summary>
    /// <param name="token">Any text.</param>
    /// <param name="what">What the token is, for the message of a failure.</param>
    public Task ShouldRefuseAsync(string token, string what) => _check(token, false, what);

    /// <summary>Asserts that the token is accepted or refused.</summary>
    public Task ShouldAnswerAsync(bool isAccepted, string token, string what) => _check(token, isAccepted, what);

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _api?.DisposeAsync() ?? ValueTask.CompletedTask;

    private static async Task CheckThroughApiAsync(TestApi api, string token, bool isAccepted, string what)
    {
        ApiAnswer answer = await api.GetMeAsync($"Bearer {token}", TestContext.Current.CancellationToken);

        answer.Should().Be(isAccepted ? ApiAnswer.Accepted : ApiAnswer.Refused, "this was sent: {0}", what);
    }

    private static async Task CheckDirectlyAsync(TokenValidator validator, string token, bool isAccepted, string what)
    {
        TokenCheckResult result = await validator.CheckAsync(token, TestContext.Current.CancellationToken);

        result.IsValid.Should().Be(isAccepted, "this was checked: {0} (error: {1})", what, result.Error);
        if (isAccepted)
        {
            string? subject = result.Identity?.FindFirst("sub")?.Value;
            subject.Should().Be(TokenScenario.Subject);
        }
        else
        {
            result.Identity.Should().BeNull();
            result.Error.Should().NotBeNull().And.NotContain(TokenScenario.Subject);
        }
    }
}
