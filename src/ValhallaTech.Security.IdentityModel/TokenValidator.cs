using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Checks tokens from the issuers that the app trusts. Threads can share it. Keep one for the life of the app, because it
/// holds the issuers' keys.
/// </summary>
public sealed class TokenValidator
{
    private readonly Dictionary<string, TrustedIssuer> _issuers = new(StringComparer.Ordinal);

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
        ArgumentNullException.ThrowIfNull(options);
        string issuer = Required(options.Issuer, nameof(options.Issuer));
        string audience = Required(options.Audience, nameof(options.Audience));

        // The client lives as long as this validator, and the app's own handler stays the app's to dispose.
        var client = new HttpClient(
            options.BackchannelHttpHandler ?? new SocketsHttpHandler { AllowAutoRedirect = false },
            disposeHandler: false)
        {
            MaxResponseContentBufferSize = PublishedKeySet.MaxAnswerLength,
        };

        IEnumerable<IssuerSettings> issuers = options.OutsideProviders
            .Select(IssuerSettings.OfOutsideProvider)
            .Prepend(IssuerSettings.OfMainIssuer(issuer, options));
        foreach (IssuerSettings settings in issuers)
        {
            if (!_issuers.TryAdd(settings.Issuer, settings.Build(audience, client, timeProvider ?? TimeProvider.System)))
            {
                throw new ArgumentException($"The issuer '{settings.Issuer}' is named twice.", nameof(options));
            }
        }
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
    public async Task<TokenCheckResult> CheckAsync(string token, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        ct.ThrowIfCancellationRequested();

        if (!TokenFormCheck.TryRead(token, out TokenForm? form, out string? error))
        {
            return TokenCheckResult.Refused(error);
        }

        if (form.Parts.Count == 5)
        {
            return TokenCheckResult.Refused("The token could not be decrypted.");
        }

        if (!TryParse(token, out JsonWebToken? jwt))
        {
            return TokenCheckResult.Refused("The token's header or claims cannot be read.");
        }

        // A JSON null gives null here. It counts as missing, and no issuer has an empty name.
        return _issuers.TryGetValue(jwt.Issuer ?? string.Empty, out TrustedIssuer? issuer)
            ? await issuer.CheckAsync(jwt, ct).ConfigureAwait(false)
            : TokenCheckResult.Refused("The token's issuer is not trusted.");
    }

    private static bool TryParse(string token, [NotNullWhen(true)] out JsonWebToken? jwt)
    {
        try
        {
            jwt = new JsonWebToken(token);
            return true;
        }
        catch (ArgumentException)
        {
            jwt = null;
            return false;
        }
    }

    private static string Required(string? value, string setting) =>
        string.IsNullOrWhiteSpace(value) ? throw new ArgumentException($"{setting} is required.") : value;
}
