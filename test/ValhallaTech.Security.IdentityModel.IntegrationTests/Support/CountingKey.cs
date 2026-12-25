using System.Security.Cryptography;
using System.Threading;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>A P-384 key that counts its key agreements. It is a new key each time, in memory only.</summary>
internal sealed class CountingKey : ECDiffieHellman
{
    private readonly ECDiffieHellman _key = Create(ECCurve.NamedCurves.nistP384);
    private int _agreements;

    /// <summary>Takes over the size of the real key.</summary>
    public CountingKey() => KeySizeValue = _key.KeySize;

    /// <summary>How often a derive method was called.</summary>
    public int Agreements => Volatile.Read(ref _agreements);

    /// <inheritdoc/>
    public override ECDiffieHellmanPublicKey PublicKey => _key.PublicKey;

    /// <inheritdoc/>
    public override ECParameters ExportParameters(bool includePrivateParameters) =>
        _key.ExportParameters(includePrivateParameters);

    /// <inheritdoc/>
    public override ECParameters ExportExplicitParameters(bool includePrivateParameters) =>
        _key.ExportExplicitParameters(includePrivateParameters);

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
            _key.Dispose();
        }

        base.Dispose(disposing);
    }

    private ECDiffieHellman Count()
    {
        Interlocked.Increment(ref _agreements);

        return _key;
    }
}
