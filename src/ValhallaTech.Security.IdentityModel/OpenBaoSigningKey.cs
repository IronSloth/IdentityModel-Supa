using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// A signing key in OpenBao. The library asks OpenBao for signatures and for public keys, and never for the private part.
/// Threads can share it, and it can be kept for the life of the app.
/// </summary>
/// <remarks>
/// <para>
/// OpenBao decides the kind of the key: <c>ecdsa-p384</c>, <c>ecdsa-p521</c>, <c>mldsa-65</c> or <c>mldsa-87</c>. The
/// library learns it when it first reads the key, which happens when a token is made or a public key is exported. So a
/// <see cref="TokenCreator"/> checks for each token, and not when it is built, that the app allows the key's algorithm.
/// </para>
/// <para>
/// <b>The key in OpenBao.</b> Let OpenBao make the key, and do not make it exportable. OpenBao then gives out the private
/// part neither in an export nor in a backup. A later change can make a key exportable, and OpenBao does not take that
/// back. So the app's OpenBao token must allow only what the library needs for this one key: <c>read</c> on
/// <c>transit/keys/&lt;name&gt;</c> and <c>update</c> on <c>transit/sign/&lt;name&gt;</c>, each with the mount path of the
/// app.
/// </para>
/// <para>
/// <b>Rotation.</b> The key ID of each key version is its RFC 7638 thumbprint, so a rotation in OpenBao gives a new key ID.
/// Signing can go on with the version before it for up to 5 minutes. A published key set is read fresh each time. It holds
/// every version from the key's <c>min_decryption_version</c> on, so tokens that an older version signed can still be
/// checked.
/// </para>
/// <para>
/// <b>Taking an old version back.</b> Only a higher <c>min_decryption_version</c> in OpenBao takes a version out of the
/// published key set. A rotation, <c>min_encryption_version</c> and a soft delete do not. Raise
/// <c>min_decryption_version</c> once the last token of the old version has ended. OpenBao refuses a value above
/// <c>min_encryption_version</c>, unless that is 0, its default. An API of this library that reads the published set can
/// count the version for up to 60 minutes after its last read. An app that gives the keys itself counts it until its
/// settings change. When a version must no longer count at once, follow "Withdraw a key at once" in the readme.
/// </para>
/// <para>
/// <b>A new key without a gap.</b> After a rotation, the new version signs as soon as the library has read it, and
/// publishing the key set is such a read. An API that read the key set less than 5 minutes ago can refuse the first tokens
/// of the new version for up to 5 minutes, because it does not read the set again before that. To change keys without this
/// gap, make a second key in OpenBao, and publish it beside the first one with
/// <see cref="TokenKey.ExportPublicKeySetAsync"/>. Wait until every API has read the new set, which is after 60 minutes for
/// an API that uses this library. Then sign with a <see cref="TokenCreator"/> for the second key, and keep the first one in
/// the set until its last token has ended.
/// </para>
/// <para>
/// <b>A new key gets a new name.</b> When a key is deleted in OpenBao and another one is made under the same name, the
/// library can go on with the key ID of the deleted key for up to 5 minutes. Tokens that are made in that time are refused.
/// </para>
/// </remarks>
public sealed class OpenBaoSigningKey : SigningKey
{
    /// <summary>How long the details of the key are kept, counted from the start of their read.</summary>
    private static readonly TimeSpan s_keptFor = TimeSpan.FromMinutes(5);

    private readonly OpenBaoClient _client;
    private readonly TimeProvider _clock;

    /// <summary>Guards every change of the three fields after it.</summary>
    private readonly Lock _lock = new();

    private volatile KeptKey? _kept;
    private Task<OpenBaoKeyDetails>? _sharedRead;

    /// <summary>The version whose refusal started <see cref="_sharedRead"/>, or null when no refusal did.</summary>
    private int? _sharedReadAfter;

    /// <summary>
    /// Checks the settings and copies them, so a later change to them has no effect. It does not contact OpenBao.
    /// </summary>
    /// <param name="options">The settings. Must not be null.</param>
    /// <param name="timeProvider">
    /// The clock that decides when the key is read again. Null means the system clock.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// A setting is missing or not allowed, such as an address that is neither <c>https</c> nor <c>http</c> on the same
    /// machine. The message names the setting.
    /// </exception>
    public OpenBaoSigningKey(OpenBaoOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _clock = timeProvider ?? TimeProvider.System;
        _client = new OpenBaoClient(options, _clock);
    }

    /// <summary>
    /// The one algorithm that this key counts for, such as <c>ES384</c>. Never null. It is known once the key has been
    /// read from OpenBao, which happens when a token is made or a public key is exported.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The key has not been read from OpenBao yet. The message names the key.
    /// </exception>
    public override string Algorithm => LastRead.Algorithm;

    /// <inheritdoc/>
    internal override string KeyId => LatestOf(LastRead).Kid;

    private OpenBaoKeyDetails LastRead => _kept?.Details
        ?? throw new InvalidOperationException($"The key '{_client.KeyName}' has not been read from OpenBao yet.");

    /// <summary>
    /// Reads the key from OpenBao and writes the public key of its latest version as a JSON Web Key, with its key ID
    /// (<c>kid</c>) and its algorithm (<c>alg</c>). The result never holds private material.
    /// </summary>
    /// <param name="ct">Cancels the export.</param>
    /// <returns>The JSON text of the key. Never null.</returns>
    /// <exception cref="InvalidOperationException">
    /// OpenBao did not give a key that the library can use. The message names OpenBao and the key.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public override async ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default) =>
        WriteJwk(LatestOf(await ReadAsync(ct).ConfigureAwait(false)));

    /// <summary>Always fails, because the library never asks OpenBao for the private part.</summary>
    /// <param name="ct">Has no effect here.</param>
    /// <returns>Nothing. The call always fails.</returns>
    /// <exception cref="NotSupportedException">Always. The message names the key.</exception>
    public override ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default) =>
        ValueTask.FromException<string>(
            new NotSupportedException($"The library never asks OpenBao for the private part of the key '{_client.KeyName}'."));

    /// <inheritdoc/>
    internal override async ValueTask<IReadOnlyList<(string KeyId, string Jwk)>> ExportPublishedJwksAsync(
        CancellationToken ct)
    {
        OpenBaoKeyDetails key = await ReadAsync(ct).ConfigureAwait(false);
        return [.. key.PublicKeys.Values.Select(version => (version.Kid, WriteJwk(version)))];
    }

    /// <inheritdoc/>
    internal override async ValueTask<(byte[] Data, byte[] Signature)> SignAsync(
        Func<string, string, byte[]> writeData,
        CancellationToken ct)
    {
        // Every step takes the version from these details, so another call that reads the key again changes nothing here.
        OpenBaoKeyDetails key = await GetDetailsAsync(refusedVersion: null, ct).ConfigureAwait(false);
        byte[] data = writeData(key.Algorithm, LatestOf(key).Kid);
        byte[]? signature = await _client.SignAsync(key, data, ct).ConfigureAwait(false);
        if (signature is null)
        {
            key = await GetDetailsAsync(key.LatestVersion, ct).ConfigureAwait(false);
            data = writeData(key.Algorithm, LatestOf(key).Kid);
            signature = await _client.SignAsync(key, data, ct).ConfigureAwait(false)
                ?? throw _client.NewError("OpenBao refused to sign, also after the library read the key again");
        }

        return (data, signature);
    }

    /// <inheritdoc/>
    private protected override void ReleaseKey() => _client.Dispose();

    private static JsonWebKey LatestOf(OpenBaoKeyDetails key) => key.PublicKeys[key.LatestVersion];

    private static string WriteJwk(JsonWebKey key)
    {
        var jwk = new JsonObject { ["kid"] = key.Kid, ["alg"] = key.Alg, ["use"] = key.Use, ["kty"] = key.Kty };
        if (key.Kty == JsonWebAlgorithmsKeyTypes.Akp)
        {
            jwk["pub"] = key.Pub;
        }
        else
        {
            jwk["crv"] = key.Crv;
            jwk["x"] = key.X;
            jwk["y"] = key.Y;
        }

        return jwk.ToJsonString();
    }

    /// <summary>
    /// Gives the details of the key for a signature: the kept ones, or those of a read that all callers share. A caller
    /// waits for the result with its own cancellation, which does not stop the read for the others.
    /// </summary>
    /// <param name="refusedVersion">
    /// The version that OpenBao just refused to sign with, or null. Kept details with that latest version do not count, and
    /// neither does a read that started before a refusal of that version. A running read that a refusal of the same or a later
    /// version started counts, and it goes before kept details of a version that was refused by then.
    /// </param>
    /// <param name="ct">Ends the wait of this caller.</param>
    private Task<OpenBaoKeyDetails> GetDetailsAsync(int? refusedVersion, CancellationToken ct)
    {
        lock (_lock)
        {
            // Another caller can have started a read already, after a refusal of this version or of a later one.
            bool isReadAfterRefusal = _sharedRead is { IsCompleted: false } && refusedVersion <= _sharedReadAfter;
            if (_kept is KeptKey kept
                && kept.Details.LatestVersion != refusedVersion
                && !(isReadAfterRefusal && kept.Details.LatestVersion <= _sharedReadAfter)
                && _clock.GetElapsedTime(kept.ReadAt) < s_keptFor)
            {
                return Task.FromResult(kept.Details);
            }

            if (_sharedRead is null or { IsCompleted: true } || (refusedVersion is not null && !isReadAfterRefusal))
            {
                _sharedRead = ReadAsync(CancellationToken.None);
                _sharedReadAfter = refusedVersion;
            }

            return OpenBaoClient.WaitForAsync(_sharedRead, ct);
        }
    }

    /// <summary>Reads the key from OpenBao, and keeps the result unless a read that started later was faster.</summary>
    private async Task<OpenBaoKeyDetails> ReadAsync(CancellationToken ct)
    {
        // A shared read starts inside the lock, where the app's code must not run.
        await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        long startedAt = _clock.GetTimestamp();
        OpenBaoKeyDetails details = await _client.ReadKeyAsync(ct).ConfigureAwait(false);
        lock (_lock)
        {
            if (_kept is null || _kept.ReadAt <= startedAt)
            {
                _kept = new KeptKey(details, startedAt);
            }
        }

        return details;
    }

    /// <summary>What a read gave, and when that read started on the clock's own count.</summary>
    private sealed record KeptKey(OpenBaoKeyDetails Details, long ReadAt);
}
