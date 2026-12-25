using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>A signing key whose private part is in the app's memory.</summary>
internal sealed class LocalSigningKey : SigningKey
{
    /// <inheritdoc/>
    public override string Algorithm => string.Empty;

    /// <inheritdoc/>
    public override ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default) =>
        ValueTask.FromResult("""{"kty":"","kid":"","alg":""}""");

    /// <inheritdoc/>
    public override ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default) =>
        ValueTask.FromResult("""{"kty":"","kid":"","alg":"","d":"","priv":""}""");

    /// <inheritdoc/>
    private protected override void ReleaseKey()
    {
    }
}
