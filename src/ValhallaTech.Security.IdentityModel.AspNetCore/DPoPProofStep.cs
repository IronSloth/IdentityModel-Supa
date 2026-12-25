using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Dpop;
using Microsoft.IdentityModel.JsonWebTokens;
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

    private static readonly DpopProofValidator s_validator = new();
    private static readonly long s_firstPossibleSecond = DateTimeOffset.MinValue.ToUnixTimeSeconds();
    private static readonly long s_lastPossibleSecond = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    /// <summary>The members that only a private or a symmetric JSON Web Key has.</summary>
    private static readonly HashSet<string> s_privateMembers =
        new(["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"], StringComparer.OrdinalIgnoreCase);

    private readonly IDPoPProofRecord _record;
    private readonly TimeProvider _clock;

    /// <summary>The process-wide factory as it was when the app started. The DPoP package verifies proofs with it.</summary>
    private readonly CryptoProviderFactory _cryptoFactory = CryptoProviderFactory.Default;

    /// <summary>
    /// Checks the DPoP settings and gets the record of used proofs, when the app starts. It also checks that
    /// <see cref="CryptoProviderFactory.Default"/> was not replaced and has no
    /// <see cref="CryptoProviderFactory.CustomCryptoProvider"/>.
    /// </summary>
    /// <remarks>
    /// A new <see cref="CryptoProviderFactory"/> of the same type cannot be told from the original one, and works like it.
    /// </remarks>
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
        if (_cryptoFactory.GetType() != typeof(CryptoProviderFactory) || IsCryptoFactoryChanged())
        {
            throw new InvalidOperationException(
                $"DPoP needs the original {nameof(CryptoProviderFactory)}.{nameof(CryptoProviderFactory.Default)}, "
                + $"without a {nameof(CryptoProviderFactory.CustomCryptoProvider)}.");
        }

        _clock = clock;
        _record = ChooseRecord(options, services, clock);
        string[] algorithms = allowES512
            ? [SigningAlgorithms.ES384, SigningAlgorithms.ES512]
            : [SigningAlgorithms.ES384];
        Algorithms = string.Join(' ', algorithms);
        PackageSettings = new DpopValidationOptions
        {
            AllowedSigningAlgorithms = new HashSet<string>(algorithms, StringComparer.Ordinal),
            MaxLifetimeInSeconds = 1,
            ClockSkewInSeconds = 60,
            MaxProofTokenSizeInBytes = 8192,
            TimeProvider = clock,
            ReplayProtectionHandledExternally = true,
        };
    }

    /// <summary>The algorithms that a proof may use, with a space between them, as the API's answer lists them.</summary>
    internal string Algorithms { get; }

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
    internal DpopValidationOptions PackageSettings { get; }

    /// <summary>
    /// Checks in this order: the token's <c>cnf.jkt</c>, that there is exactly one <c>DPoP</c> header, the form of the
    /// proof, the proof itself with the DPoP package, that its <c>jwk</c> is only a public key, the path that it names with
    /// <see cref="CallerAddress"/>, its age with <see cref="ProofAge"/>, its <c>exp</c> and <c>nbf</c> with
    /// <see cref="LifetimeRule"/> when it has them, and last the record of used proofs. The first failure ends the step, so
    /// a refused proof is never recorded. The proof is also refused when <see cref="CryptoProviderFactory.Default"/> was
    /// changed after the app started.
    /// </summary>
    /// <param name="request">The request, with its method, address and <c>DPoP</c> headers.</param>
    /// <param name="token">The accepted token, exactly as the request had it.</param>
    /// <param name="identity">The identity that the token check gave for <paramref name="token"/>.</param>
    /// <param name="ct">Cancels the check.</param>
    /// <returns>The result.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    internal async Task<DPoPProofResult> CheckAsync(
        HttpRequest request,
        string token,
        ClaimsIdentity identity,
        CancellationToken ct)
    {
        if (ReadKeyThumbprint(identity) is not { } thumbprint)
        {
            return RefuseToken("The token does not name its caller's key in cnf.jkt.");
        }

        if (request.Headers["DPoP"] is not [{ } proof])
        {
            return RefuseProof("The request does not have exactly one DPoP header.");
        }

        if (!TokenFormCheck.TryRead(proof, out TokenForm? form, out string? formError))
        {
            return RefuseProof($"The form of the DPoP proof is wrong. {formError}");
        }

        if (IsCryptoFactoryChanged())
        {
            return RefuseProof($"The app changed {nameof(CryptoProviderFactory)} after it started, so no DPoP proof counts.");
        }

        if (CallerAddress.Read(request) is not { } address)
        {
            return RefuseProof("The request has no address that a DPoP proof can name.");
        }

        DpopValidationResult result = await s_validator
            .ValidateAsync(proof, request.Method, address, token, thumbprint, PackageSettings, ct)
            .ConfigureAwait(false);
        if (result.Error is { } error)
        {
            // The package's message can hold text from the proof. The name of the failure cannot.
            return error.FailureType == DpopValidationFailureType.CnfJktMismatch
                || error.FailureType == DpopValidationFailureType.CnfJktMissing
                    ? RefuseToken("The token names another key than the DPoP proof.")
                    : RefuseProof($"The DPoP proof is wrong: {error.FailureType.Name}.");
        }

        // A proof holds only the public part of its key.
        if (!StrictJson.TryReadMember(form.Header, "jwk", JsonValueKind.Object, out JsonElement jwk)
            || jwk.EnumerateObject().Any(member => s_privateMembers.Contains(member.Name)))
        {
            return RefuseProof("The DPoP proof's jwk is not only a public key.");
        }

        // The form check has read the same claims, and the package accepts a proof only with an iat and a jti.
        StrictJson.TryReadObject(Base64Url.DecodeFromChars(form.Parts[1]), out JsonElement claims);

        // The package compares the addresses as Uri reads them. The path must also be the one that the server reads.
        if (!CallerAddress.HasPathOf(address, StrictJson.ReadText(claims, "htu")))
        {
            return RefuseProof("The DPoP proof's htu does not have the path that the server reads in the request.");
        }

        // The package rounds a time with a fraction, so its limits do not hold for one.
        if (!claims.GetProperty("iat").TryGetInt64(out long issuedAt))
        {
            return RefuseProof("The DPoP proof's iat is not a whole number.");
        }

        DateTimeOffset now = _clock.GetUtcNow();
        if (!ProofAge.IsRecent(DateTimeOffset.FromUnixTimeSeconds(issuedAt), now))
        {
            return RefuseProof("The DPoP proof is too old.");
        }

        // A proof needs neither of these, and the package does not check them. RFC 7519 defines both for every JWT.
        if (!TryReadTime(claims, "exp", out DateTime? expires) || !TryReadTime(claims, "nbf", out DateTime? notBefore))
        {
            return RefuseProof("The DPoP proof has an exp or an nbf that is no time in whole seconds.");
        }

        if (!LifetimeRule.IsCurrent(notBefore, expires ?? DateTime.MaxValue, now))
        {
            return RefuseProof("The DPoP proof's exp has passed, or its nbf lies ahead.");
        }

        return await RecordAsync(MakeProofId(thumbprint, claims.GetProperty("jti").GetString()!), ct).ConfigureAwait(false);
    }

    private static DPoPProofResult RefuseToken(string error) => new(DPoPProofOutcome.TokenRefused, error);

    private static DPoPProofResult RefuseProof(string error) => new(DPoPProofOutcome.ProofRefused, error);

    private static DPoPProofResult RecordIsUnavailable(string error) => new(DPoPProofOutcome.RecordUnavailable, error);

    private static IDPoPProofRecord ChooseRecord(DPoPOptions options, IServiceProvider services, TimeProvider clock) =>
        (options.SharedProofRecord, options.RunsAsOneCopy) switch
        {
            (null, true) => new SingleCopyProofRecord(clock),
            ({ } getRecord, false) => getRecord(services)
                ?? throw new ArgumentException($"{nameof(options.SharedProofRecord)} returned null.", nameof(options)),
            _ => throw new ArgumentException(
                $"Set exactly one of {nameof(options.SharedProofRecord)} and {nameof(options.RunsAsOneCopy)}.",
                nameof(options)),
        };

    /// <summary>
    /// Reads the thumbprint from the checked token itself, because the identity's claims do not show whether <c>cnf</c> was
    /// an object or a list of one.
    /// </summary>
    private static string? ReadKeyThumbprint(ClaimsIdentity identity)
    {
        if (identity is not CaseSensitiveClaimsIdentity { SecurityToken: JsonWebToken token }
            || !token.TryGetPayloadValue("cnf", out object? value)
            || value is not JsonElement { ValueKind: JsonValueKind.Object } confirmation
            || !confirmation.TryGetProperty("jkt", out JsonElement thumbprint))
        {
            return null;
        }

        try
        {
            return thumbprint.GetString();
        }
        catch (InvalidOperationException)
        {
            // It is no text, or a text with half of a surrogate pair.
            return null;
        }
    }

    /// <summary>Reads a claim that holds a time in whole seconds. A missing claim gives null.</summary>
    /// <returns>Whether the claim is missing or holds such a time.</returns>
    private static bool TryReadTime(JsonElement claims, string name, out DateTime? time)
    {
        time = null;
        if (!claims.TryGetProperty(name, out JsonElement value))
        {
            return true;
        }

        // The package has refused a proof whose exp or nbf is no number.
        if (!value.TryGetInt64(out long seconds)
            || seconds < s_firstPossibleSecond
            || seconds > s_lastPossibleSecond)
        {
            return false;
        }

        time = DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;

        return true;
    }

    /// <summary>
    /// Makes the ID of a proof. The thumbprint always has 43 characters and no dot, so two different pairs never give the
    /// same text.
    /// </summary>
    private static string MakeProofId(string thumbprint, string id) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes($"{thumbprint}.{id}")));

    private bool IsCryptoFactoryChanged() =>
        CryptoProviderFactory.Default != _cryptoFactory || _cryptoFactory.CustomCryptoProvider is not null;

    /// <summary>Asks the record whether the proof is new, for at most <see cref="s_recordTimeLimit"/>.</summary>
    private async Task<DPoPProofResult> RecordAsync(string proofId, CancellationToken ct)
    {
        using var limit = new CancellationTokenSource(s_recordTimeLimit, _clock);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
        try
        {
            // The app's code runs on another thread, so the request also goes on when that code blocks its thread.
            bool isNew = await Task
                .Run(() => _record.TryAddAsync(proofId, s_keepFor, stop.Token).AsTask(), stop.Token)
                .WaitAsync(stop.Token)
                .ConfigureAwait(false);

            return isNew
                ? new DPoPProofResult(DPoPProofOutcome.Accepted, null)
                : RefuseProof("The DPoP proof was used before.");
        }
        catch (Exception e)
        {
            // A canceled request is no failure of the record.
            ct.ThrowIfCancellationRequested();

            // The message of the app's exception can hold anything, so only its type goes to the log.
            return RecordIsUnavailable(limit.IsCancellationRequested
                ? "The record of used DPoP proofs gave no answer in time."
                : $"The record of used DPoP proofs failed with {e.GetType()}.");
        }
    }
}
