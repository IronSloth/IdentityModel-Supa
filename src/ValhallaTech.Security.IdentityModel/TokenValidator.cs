using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Checks tokens from the issuers that the app trusts. Threads can share it. Keep one for the life of the app, because it
/// holds the issuers' keys.
/// </summary>
public sealed class TokenValidator
{
    /// <summary>The answer for every token. Checking is not built yet.</summary>
    private readonly TokenCheckResult _refused = new() { Error = string.Empty };

    /// <summary>Checks the settings and copies them, so a later change to them has no effect.</summary>
    /// <param name="options">The settings. Must not be null.</param>
    /// <param name="timeProvider">
    /// The clock for token times and for the age of issuer keys. Null means the system clock.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// A setting is missing, is not allowed, or contradicts another one. The message names it.
    /// </exception>
    public TokenValidator(TokenValidatorOptions options, TimeProvider? timeProvider = null)
    {
    }

    /// <summary>
    /// Checks a token's form, signature, algorithm, issuer, audience, type and lifetime. A refused token is a result, never
    /// an exception.
    /// </summary>
    /// <param name="token">The token in its compact form. Must not be null. Text that is not a token is refused.</param>
    /// <param name="ct">Cancels the check.</param>
    /// <returns>The result. Never null.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> is null.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public Task<TokenCheckResult> CheckAsync(string token, CancellationToken ct = default) =>
        Task.FromResult(_refused);
}
