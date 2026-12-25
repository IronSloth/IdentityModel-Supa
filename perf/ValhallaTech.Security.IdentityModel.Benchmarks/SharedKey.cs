using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// One new signing key of a house algorithm. Both sides sign with the same key object. It lives as long as the process, like
/// the key of an app.
/// </summary>
internal sealed class SharedKey
{
    private readonly SigningKey _key;
    private readonly SigningCredentials _credentials;

    /// <summary>Makes the key.</summary>
    /// <param name="algorithm">The house algorithm. The system must support it.</param>
    internal SharedKey(string algorithm)
    {
        (_key, SecurityKey microsoftKey) = NewKey(algorithm);
        microsoftKey.KeyId = GoodToken.SigningKeyId;
        _credentials = new SigningCredentials(microsoftKey, algorithm);
        Creator = LibrarySide.NewCreator(_key);
    }

    /// <summary>The library's token creator with the key.</summary>
    internal TokenCreator Creator { get; }

    /// <summary>Makes a token with the library.</summary>
    internal Task<string> MakeWithLibraryAsync() => Creator.CreateSignedAsync(LibrarySide.Describe(GoodToken.s_lifetime));

    /// <summary>Makes a token with Microsoft.IdentityModel.</summary>
    internal Task<string> MakeWithMicrosoftAsync() =>
        Task.FromResult(MicrosoftSide.Make(_credentials, GoodToken.s_lifetime));

    /// <summary>Reads the public part, which both sides get for a check.</summary>
    internal async Task<JsonWebKey> ReadPublicPartAsync() => new(await _key.ExportPublicJwkAsync().ConfigureAwait(false));

    private static (SigningKey Library, SecurityKey Microsoft) NewKey(string algorithm)
    {
        if (algorithm is SigningAlgorithms.ES384 or SigningAlgorithms.ES512)
        {
            var ec = ECDsa.Create(algorithm == SigningAlgorithms.ES384
                ? ECCurve.NamedCurves.nistP384
                : ECCurve.NamedCurves.nistP521);

            return (SigningKey.FromECDsa(ec, algorithm, GoodToken.SigningKeyId), new ECDsaSecurityKey(ec));
        }

        var mlDsa = MLDsa.GenerateKey(algorithm == SigningAlgorithms.MLDsa65
            ? MLDsaAlgorithm.MLDsa65
            : MLDsaAlgorithm.MLDsa87);

        return (SigningKey.FromMLDsa(mlDsa, GoodToken.SigningKeyId), new MlDsaSecurityKey(mlDsa));
    }
}
