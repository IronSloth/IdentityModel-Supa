using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>A key that counts its key agreements. One thread uses it at a time.</summary>
/// <param name="key">The real key. It is disposed with this one.</param>
internal sealed class CountingKey(ECDiffieHellman key) : ECDiffieHellman
{
    /// <summary>How often a derive method was called.</summary>
    internal int Agreements { get; private set; }

    /// <inheritdoc/>
    public override int KeySize => key.KeySize;

    /// <inheritdoc/>
    public override ECDiffieHellmanPublicKey PublicKey => key.PublicKey;

    /// <inheritdoc/>
    public override ECParameters ExportParameters(bool includePrivateParameters) =>
        key.ExportParameters(includePrivateParameters);

    /// <inheritdoc/>
    public override ECParameters ExportExplicitParameters(bool includePrivateParameters) =>
        key.ExportExplicitParameters(includePrivateParameters);

    /// <inheritdoc/>
    public override byte[] DeriveKeyMaterial(ECDiffieHellmanPublicKey otherPartyPublicKey) =>
        Count().DeriveKeyMaterial(otherPartyPublicKey);

    /// <inheritdoc/>
    public override byte[] DeriveKeyFromHash(
        ECDiffieHellmanPublicKey otherPartyPublicKey,
        HashAlgorithmName hashAlgorithm,
        byte[]? secretPrepend,
        byte[]? secretAppend) =>
        Count().DeriveKeyFromHash(otherPartyPublicKey, hashAlgorithm, secretPrepend, secretAppend);

    /// <inheritdoc/>
    public override byte[] DeriveKeyFromHmac(
        ECDiffieHellmanPublicKey otherPartyPublicKey,
        HashAlgorithmName hashAlgorithm,
        byte[]? hmacKey,
        byte[]? secretPrepend,
        byte[]? secretAppend) =>
        Count().DeriveKeyFromHmac(otherPartyPublicKey, hashAlgorithm, hmacKey, secretPrepend, secretAppend);

    /// <inheritdoc/>
    public override byte[] DeriveKeyTls(ECDiffieHellmanPublicKey otherPartyPublicKey, byte[] prfLabel, byte[] prfSeed) =>
        Count().DeriveKeyTls(otherPartyPublicKey, prfLabel, prfSeed);

    /// <inheritdoc/>
    public override byte[] DeriveRawSecretAgreement(ECDiffieHellmanPublicKey otherPartyPublicKey) =>
        Count().DeriveRawSecretAgreement(otherPartyPublicKey);

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            key.Dispose();
        }

        base.Dispose(disposing);
    }

    private ECDiffieHellman Count()
    {
        Agreements++;

        return key;
    }
}
