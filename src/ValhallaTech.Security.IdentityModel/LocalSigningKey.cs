using System;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.Unicode;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>A signing key whose private part is in the app's memory.</summary>
internal sealed class LocalSigningKey : SigningKey
{
    private readonly AsymmetricSecurityKey _key;
    private readonly IDisposable? _ownedKey;
    private readonly SignatureProvider _signer;

    /// <summary>Takes a key that is already known to fit the algorithm, and shows that it can sign.</summary>
    /// <param name="key">An <see cref="ECDsaSecurityKey"/> or a <see cref="MlDsaSecurityKey"/>.</param>
    /// <param name="algorithm">The one house algorithm of the key.</param>
    /// <param name="keyId">The key ID. Null means the key's RFC 7638 thumbprint.</param>
    /// <param name="ownedKey">What to dispose with this key, or null when the key stays the app's own.</param>
    /// <exception cref="ArgumentException">
    /// The key ID is empty or not valid Unicode text, or the key has no private part.
    /// </exception>
    internal LocalSigningKey(AsymmetricSecurityKey key, string algorithm, string? keyId, IDisposable? ownedKey)
    {
        if (keyId is "")
        {
            throw new ArgumentException("The key ID must not be empty.", nameof(keyId));
        }

        if (!Utf16.IsValid(keyId))
        {
            throw new ArgumentException("The key ID must be valid Unicode text.", nameof(keyId));
        }

        _key = key;
        _ownedKey = ownedKey;
        Algorithm = algorithm;
        KeyId = keyId ?? JwkParts.Encode(key.ComputeJwkThumbprint());
        try
        {
            // The app may dispose its key and make another object from the same parts, so nothing is cached here.
            _signer = LibraryCrypto.s_factory.CreateForSigning(key, algorithm, cacheProvider: false);
            _signer.Sign([0]);
        }
        catch (Exception e) when (e is CryptographicException or InvalidOperationException)
        {
            throw new ArgumentException($"The key '{KeyId}' cannot sign. It needs its private part.", nameof(key), e);
        }
    }

    /// <inheritdoc/>
    public override string Algorithm { get; }

    /// <inheritdoc/>
    internal override string KeyId { get; }

    /// <inheritdoc/>
    public override ValueTask<string> ExportPublicJwkAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return ValueTask.FromResult(WriteJwk(withPrivatePart: false));
    }

    /// <inheritdoc/>
    public override ValueTask<string> ExportPrivateJwkAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            return ValueTask.FromResult(WriteJwk(withPrivatePart: true));
        }
        catch (CryptographicException e)
        {
            throw new NotSupportedException($"The key '{KeyId}' does not give out its private part.", e);
        }
    }

    /// <inheritdoc/>
    internal override ValueTask<(byte[] Data, byte[] Signature)> SignAsync(
        Func<string, string, byte[]> writeData,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        byte[] data = writeData(Algorithm, KeyId);
        return ValueTask.FromResult((data, _signer.Sign(data)));
    }

    /// <inheritdoc/>
    private protected override void ReleaseKey()
    {
        _signer.Dispose();
        _ownedKey?.Dispose();
    }

    private string WriteJwk(bool withPrivatePart)
    {
        var jwk = new JsonObject { ["kid"] = KeyId, ["alg"] = Algorithm, ["use"] = JsonWebKeyUseNames.Sig };
        if (_key is MlDsaSecurityKey { MLDsa: MLDsa mlDsa })
        {
            jwk["kty"] = JsonWebAlgorithmsKeyTypes.Akp;
            jwk["pub"] = JwkParts.Encode(mlDsa.ExportMLDsaPublicKey());
            if (withPrivatePart)
            {
                jwk["priv"] = JwkParts.Encode(mlDsa.ExportMLDsaPrivateSeed());
            }
        }
        else
        {
            ECParameters parameters = ((ECDsaSecurityKey)_key).ECDsa.ExportParameters(withPrivatePart);
            jwk["kty"] = JsonWebAlgorithmsKeyTypes.EllipticCurve;
            jwk["crv"] = EcAlgorithm.WithName(Algorithm)?.CurveName;
            jwk["x"] = JwkParts.Encode(parameters.Q.X);
            jwk["y"] = JwkParts.Encode(parameters.Q.Y);
            if (withPrivatePart)
            {
                jwk["d"] = JwkParts.Encode(parameters.D);
            }
        }

        return jwk.ToJsonString();
    }
}
