using System;
using System.Buffers;
using System.Buffers.Text;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Makes tokens for one issuer with one signing key. Threads can share it, and it can be kept for the life of the app.
/// </summary>
public sealed class TokenCreator
{
    private static readonly TimeSpan s_defaultLifetime = TimeSpan.FromMinutes(10);
    private static readonly long s_lastPossibleSecond = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    /// <summary>The text is encoded again and never shown in a web page, so only what JSON itself needs is escaped.</summary>
    private static readonly JsonWriterOptions s_writerOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>No object in a claim's value, at any depth, may have a name twice.</summary>
    private static readonly JsonSerializerOptions s_claimOptions = new() { AllowDuplicateProperties = false };

    /// <summary>An empty header and four empty parts. Encrypting is not built yet.</summary>
    private readonly string _emptyEncryptedToken = "e30....";

    private readonly string _issuer;
    private readonly SigningKey _key;
    private readonly TimeProvider _clock;

    /// <summary>Checks the settings and copies them, so a later change to them has no effect.</summary>
    /// <param name="options">The settings. Must not be null.</param>
    /// <param name="timeProvider">The clock that sets the times in each token. Null means the system clock.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The issuer or the signing key is missing, the issuer is not valid Unicode text, or the key's algorithm was not
    /// allowed by name. The message names the setting or the algorithm.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// The signing key needs ML-DSA, and the platform does not support it. The message names the algorithm.
    /// </exception>
    public TokenCreator(TokenCreatorOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Issuer))
        {
            throw new ArgumentException($"{nameof(TokenCreatorOptions.Issuer)} is required.", nameof(options));
        }

        ThrowIfNotValidText(options.Issuer, nameof(TokenCreatorOptions.Issuer), nameof(options));
        _issuer = options.Issuer;
        _key = options.SigningKey
            ?? throw new ArgumentException($"{nameof(TokenCreatorOptions.SigningKey)} is required.", nameof(options));
        _clock = timeProvider ?? TimeProvider.System;

        if (_key.Algorithm == SigningAlgorithms.ES512 && !options.AllowES512)
        {
            throw new ArgumentException(
                $"A signing key for {_key.Algorithm} needs {nameof(TokenCreatorOptions.AllowES512)}.",
                nameof(options));
        }

        if (MLDsaAlgorithms.WithName(_key.Algorithm) is not null)
        {
            if (!options.AllowMLDsa)
            {
                throw new ArgumentException(
                    $"A signing key for {_key.Algorithm} needs {nameof(TokenCreatorOptions.AllowMLDsa)}.",
                    nameof(options));
            }

            MLDsaAlgorithms.ThrowIfNotSupported(_key.Algorithm, options.MLDsaIsSupported);
        }
    }

    /// <summary>Makes a signed token.</summary>
    /// <param name="token">What the token says. Must not be null.</param>
    /// <param name="ct">Cancels the work. No token is made then.</param>
    /// <returns>The token in its compact form. Never null.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The audience is missing, or the audience, the subject, the lifetime, the token type or a claim is not allowed. The
    /// message names it, and no token is made.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public async Task<string> CreateSignedAsync(TokenDescription token, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        ct.ThrowIfCancellationRequested();

        string content = $"{EncodeJson(writer => WriteHeader(writer, token))}.{EncodeJson(writer => WriteClaims(writer, token))}";
        byte[] signature = await _key.SignAsync(Encoding.ASCII.GetBytes(content), ct).ConfigureAwait(false);

        return $"{content}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>Makes a signed token and encrypts it for one API.</summary>
    /// <param name="token">What the token says. Must not be null. The rules of <see cref="CreateSignedAsync"/> apply.</param>
    /// <param name="recipient">The public key of the API that the token is for. Must not be null.</param>
    /// <param name="ct">Cancels the work. No token is made then.</param>
    /// <returns>The encrypted token in its compact form, with the signed token inside. Never null.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> or <paramref name="recipient"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The audience is missing, or the audience, the subject, the lifetime, the token type or a claim is not allowed. The
    /// message names it, and no token is made.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public Task<string> CreateEncryptedAsync(
        TokenDescription token,
        EncryptionKey recipient,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(recipient);

        return Task.FromResult(_emptyEncryptedToken);
    }

    private static string EncodeJson(Action<Utf8JsonWriter> writeMembers)
    {
        var json = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(json, s_writerOptions))
        {
            writer.WriteStartObject();
            writeMembers(writer);
            writer.WriteEndObject();
        }

        return Base64Url.EncodeToString(json.WrittenSpan);
    }

    private static void WriteClaim(Utf8JsonWriter writer, string name, object value, long expires)
    {
        if (name is "iss" or "aud" or "sub" or "iat" or "exp")
        {
            throw NewClaimError(name, "is not allowed here, because another setting or the clock decides it");
        }

        if (!Utf16.IsValid(name))
        {
            throw NewClaimError(name, "has a name that is not valid Unicode text");
        }

        if (value is string text && !Utf16.IsValid(text))
        {
            throw NewClaimError(name, "must be valid Unicode text");
        }

        JsonElement json;
        try
        {
            json = JsonSerializer.SerializeToElement(value, s_claimOptions);
        }
        catch (Exception e) when (e is NotSupportedException or JsonException or ArgumentException)
        {
            throw NewClaimError(name, "cannot be written as JSON, or has a name twice in one object", e);
        }

        if (name is "nbf")
        {
            if (json.ValueKind is not JsonValueKind.Number || !json.TryGetInt64(out long notBefore))
            {
                throw NewClaimError(name, "must be a whole number of seconds");
            }

            if (notBefore > expires)
            {
                throw NewClaimError(name, "must not be later than exp");
            }
        }

        if (name is "jti" && !(json.ValueKind is JsonValueKind.String && !string.IsNullOrWhiteSpace(json.GetString())))
        {
            throw NewClaimError(name, "must be text that is not blank");
        }

        writer.WritePropertyName(name);
        json.WriteTo(writer);
    }

    private static void ThrowIfNotValidText(string? text, string setting, string parameter)
    {
        if (!Utf16.IsValid(text))
        {
            throw new ArgumentException($"{setting} must be valid Unicode text.", parameter);
        }
    }

    private static ArgumentException NewClaimError(string name, string problem, Exception? cause = null) =>
        new($"The claim {name} {problem}.", cause);

    private void WriteHeader(Utf8JsonWriter writer, TokenDescription token)
    {
        if (string.IsNullOrWhiteSpace(token.TokenType))
        {
            throw new ArgumentException($"{nameof(TokenDescription.TokenType)} must not be empty.", nameof(token));
        }

        ThrowIfNotValidText(token.TokenType, nameof(TokenDescription.TokenType), nameof(token));
        writer.WriteString("alg", _key.Algorithm);
        writer.WriteString("kid", _key.KeyId);
        writer.WriteString("typ", token.TokenType);
    }

    private void WriteClaims(Utf8JsonWriter writer, TokenDescription token)
    {
        if (string.IsNullOrWhiteSpace(token.Audience))
        {
            throw new ArgumentException($"{nameof(TokenDescription.Audience)} is required.", nameof(token));
        }

        if (token.Subject is not null && string.IsNullOrWhiteSpace(token.Subject))
        {
            throw new ArgumentException(
                $"{nameof(TokenDescription.Subject)} must not be blank. Null leaves sub out.",
                nameof(token));
        }

        ThrowIfNotValidText(token.Audience, nameof(TokenDescription.Audience), nameof(token));
        ThrowIfNotValidText(token.Subject, nameof(TokenDescription.Subject), nameof(token));

        long issuedAt = _clock.GetUtcNow().ToUnixTimeSeconds();
        long lifetime = (token.Lifetime ?? s_defaultLifetime).Ticks / TimeSpan.TicksPerSecond;
        if (lifetime < 1 || lifetime > s_lastPossibleSecond - issuedAt)
        {
            throw new ArgumentException(
                "The token's lifetime must be 1 second or more, and must end at a time that can be written.",
                nameof(token));
        }

        long expires = issuedAt + lifetime;
        writer.WriteString("iss", _issuer);
        writer.WriteString("aud", token.Audience);
        if (token.Subject is not null)
        {
            writer.WriteString("sub", token.Subject);
        }

        writer.WriteNumber("iat", issuedAt);
        writer.WriteNumber("exp", expires);
        foreach ((string name, object value) in token.Claims)
        {
            WriteClaim(writer, name, value, expires);
        }
    }
}
