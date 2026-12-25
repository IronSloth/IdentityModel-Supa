using System;
using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>A new P-384 key object of the app that lets a test see and change what the library does with it.</summary>
internal sealed class WatchedKey : ECDiffieHellman
{
    private readonly ECDiffieHellman _key = TestEncryption.NewP384();

    /// <summary>Takes over the size of the real key.</summary>
    public WatchedKey() => KeySizeValue = _key.KeySize;

    /// <summary>Runs in place of each key agreement, and gets the real one.</summary>
    public Func<Func<byte[]>, byte[]> Agree { get; set; } = agree => agree();

    /// <summary>Whether the key gives out its private part.</summary>
    public bool IsExportable { get; init; } = true;

    /// <inheritdoc/>
    public override ECDiffieHellmanPublicKey PublicKey => _key.PublicKey;

    /// <inheritdoc/>
    public override ECParameters ExportParameters(bool includePrivateParameters) =>
        includePrivateParameters && !IsExportable
            ? throw new CryptographicException("This key stays where it is.")
            : _key.ExportParameters(includePrivateParameters);

    /// <inheritdoc/>
    public override byte[] DeriveKeyFromHash(
        ECDiffieHellmanPublicKey otherPartyPublicKey,
        HashAlgorithmName hashAlgorithm,
        byte[]? secretPrepend,
        byte[]? secretAppend) =>
        Agree(() => _key.DeriveKeyFromHash(otherPartyPublicKey, hashAlgorithm, secretPrepend, secretAppend));

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _key.Dispose();
        }

        base.Dispose(disposing);
    }
}
