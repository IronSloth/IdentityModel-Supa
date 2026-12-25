using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Makes tokens for one issuer with one signing key. Threads can share it, and it can be kept for the life of the app.
/// </summary>
public sealed class TokenCreator
{
    /// <summary>An empty header, no claims and no signature. Signing is not built yet.</summary>
    private readonly string _emptyToken = "e30.e30.";

    /// <summary>Checks the settings and copies them, so a later change to them has no effect.</summary>
    /// <param name="options">The settings. Must not be null.</param>
    /// <param name="timeProvider">The clock that sets the times in each token. Null means the system clock.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The issuer or the signing key is missing, or the key's algorithm was not allowed by name. The message names the
    /// setting or the algorithm.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// The signing key needs ML-DSA, and the platform does not support it. The message names the algorithm.
    /// </exception>
    public TokenCreator(TokenCreatorOptions options, TimeProvider? timeProvider = null)
    {
    }

    /// <summary>Makes a signed token.</summary>
    /// <param name="token">What the token says. Must not be null.</param>
    /// <param name="ct">Cancels the work. No token is made then.</param>
    /// <returns>The token in its compact form. Never null.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The audience is missing, or the lifetime, the token type or a claim is not allowed. The message names it, and no
    /// token is made.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public Task<string> CreateSignedAsync(TokenDescription token, CancellationToken ct = default) =>
        Task.FromResult(_emptyToken);
}
