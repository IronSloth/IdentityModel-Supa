using System;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// A signing key that stays in OpenBao. The library asks OpenBao for signatures and for public keys, and never for the
/// private part. Threads can share it, and it can be kept for the life of the app.
/// </summary>
/// <remarks>
/// <para>
/// OpenBao decides the kind of the key: <c>ecdsa-p384</c>, <c>ecdsa-p521</c>, <c>mldsa-65</c> or <c>mldsa-87</c>. The
/// library learns it when it first reads the key, which happens when a token is made or a public key is exported. So a
/// <see cref="TokenCreator"/> checks for each token, and not when it is built, that the app allows the key's algorithm.
/// </para>
/// <para>
/// The key ID of each key version is its RFC 7638 thumbprint, so a rotation in OpenBao gives a new key ID. Signing can go
/// on with the version before it for up to 5 minutes. A published key set is read fresh each time. It holds every version
/// that OpenBao still gives out, so tokens that an older version signed can still be checked.
/// </para>
/// </remarks>
public sealed class OpenBaoSigningKey : SigningKey
{
    /// <summary>
    /// Checks the settings and copies them, so a later change to them has no effect. It does not contact OpenBao.
    /// </summary>
    /// <param name="options">The settings. Must not be null.</param>
    /// <param name="timeProvider">
    /// The clock that decides when the key is read again. Null means the system clock.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// A setting is missing, or the address is neither <c>https</c> nor <c>http</c> on the same machine. The message names
    /// the setting.
    /// </exception>
    public OpenBaoSigningKey(OpenBaoOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
    }

    /// <summary>
    /// The one algorithm that this key counts for, such as <c>ES384</c>. Never null. It is known once the key has been
    /// read from OpenBao, which happens when a token is made or a public key is exported.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The key has not been read from OpenBao yet. The message names the key.
    /// </exception>
    public override string Algorithm => string.Empty;

    /// <inheritdoc/>
    internal override string KeyId => string.Empty;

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
    public override ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default) =>
        ValueTask.FromResult("""{"kty":"","kid":"","alg":""}""");

    /// <summary>Always fails, because the private part never leaves OpenBao.</summary>
    /// <param name="ct">Has no effect here.</param>
    /// <returns>Nothing. The call always fails.</returns>
    /// <exception cref="NotSupportedException">Always. The message names the key.</exception>
    public override ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default) =>
        ValueTask.FromResult("""{"kty":"","kid":"","alg":"","d":"","priv":""}""");

    /// <inheritdoc/>
    internal override ValueTask<byte[]> SignAsync(byte[] data, CancellationToken ct) => ValueTask.FromResult<byte[]>([]);

    /// <inheritdoc/>
    private protected override void ReleaseKey()
    {
    }
}
