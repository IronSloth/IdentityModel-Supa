using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Dpop;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>
/// Checks the DPoP proof of a request whose token was already accepted. An app with DPoP on has one, and threads can share
/// it.
/// </summary>
internal sealed class DPoPProofStep
{
    /// <summary>How long the record holds a used proof.</summary>
    internal static readonly TimeSpan s_keepFor = TimeSpan.FromSeconds(180);

    /// <summary>How long a request waits for the record of used proofs.</summary>
    internal static readonly TimeSpan s_recordTimeLimit = TimeSpan.FromSeconds(2);

    /// <summary>The answer for every request. Checking is not built yet.</summary>
    private readonly DPoPProofResult _noDecision = new(DPoPProofOutcome.None, string.Empty);

    /// <summary>
    /// Checks the DPoP settings and gets the record of used proofs, when the app starts. It also checks that
    /// <see cref="CryptoProviderFactory.Default"/> was not replaced and has no
    /// <see cref="CryptoProviderFactory.CustomCryptoProvider"/>.
    /// </summary>
    /// <param name="options">The app's DPoP settings.</param>
    /// <param name="allowES512">Whether the app chose ES512.</param>
    /// <param name="services">The app's services, for <see cref="DPoPOptions.SharedProofRecord"/>.</param>
    /// <param name="clock">The app's clock.</param>
    /// <exception cref="ArgumentException">
    /// A setting is missing or contradicts another one, or the shared record is null. The message names the settings.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// <see cref="CryptoProviderFactory.Default"/> was changed. The message names <c>CryptoProviderFactory</c>.
    /// </exception>
    internal DPoPProofStep(DPoPOptions options, bool allowES512, IServiceProvider services, TimeProvider clock)
    {
    }

    /// <summary>The settings that the DPoP package gets for every proof.</summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><see cref="DpopValidationOptions.AllowedSigningAlgorithms"/>: ES384, and ES512 when the app chose it.</item>
    /// <item><see cref="DpopValidationOptions.MaxLifetimeInSeconds"/>: 1, the smallest that the package allows.</item>
    /// <item><see cref="DpopValidationOptions.ClockSkewInSeconds"/>: 60.</item>
    /// <item><see cref="DpopValidationOptions.MaxProofTokenSizeInBytes"/>: 8,192.</item>
    /// <item><see cref="DpopValidationOptions.TimeProvider"/>: the app's clock.</item>
    /// <item>
    /// <see cref="DpopValidationOptions.ReplayProtectionHandledExternally"/>: true, because this step asks the record of
    /// used proofs itself.
    /// </item>
    /// </list>
    /// </remarks>
    internal DpopValidationOptions PackageSettings { get; } = new();

    /// <summary>
    /// Checks in this order: the token's <c>cnf.jkt</c>, that there is exactly one <c>DPoP</c> header, the form of the
    /// proof, the proof itself with the DPoP package, its age with <see cref="ProofAge"/>, and last the record of used
    /// proofs. The first failure ends the step, so a refused proof is never recorded. The proof is also refused when
    /// <see cref="CryptoProviderFactory.Default"/> was changed after the app started.
    /// </summary>
    /// <param name="request">The request, with its method, address and <c>DPoP</c> headers.</param>
    /// <param name="token">The accepted token, exactly as the request had it.</param>
    /// <param name="identity">The identity that the token check gave for <paramref name="token"/>.</param>
    /// <param name="ct">Cancels the check.</param>
    /// <returns>The result.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    internal Task<DPoPProofResult> CheckAsync(
        HttpRequest request,
        string token,
        ClaimsIdentity identity,
        CancellationToken ct) => Task.FromResult(_noDecision);
}
