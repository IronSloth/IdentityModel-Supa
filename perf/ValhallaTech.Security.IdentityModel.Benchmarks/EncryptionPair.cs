using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// The signing key of an issuer and the decryption key of an API, which is the same one for both sides. The keys live as long
/// as the process, like the keys of an app.
/// </summary>
internal sealed class EncryptionPair
{
    private readonly SharedKey _signingKey;
    private readonly EncryptionKey _recipient;

    private EncryptionPair(SharedKey signingKey, JsonWebKey issuerKey)
    {
        // The library uses this object and does not copy it, so it stays open.
        var decryption = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using ECDiffieHellmanPublicKey publicPart = decryption.PublicKey;
        var microsoftKey = new ECDsaSecurityKey(ECDsa.Create(decryption.ExportParameters(includePrivateParameters: true)))
        {
            KeyId = GoodToken.DecryptionKeyId,
        };

        _signingKey = signingKey;
        _recipient = EncryptionKey.FromECDiffieHellman(publicPart, GoodToken.DecryptionKeyId);
        Validator = LibrarySide.NewValidator(
            issuerKey,
            DecryptionKey.FromECDiffieHellman(decryption, GoodToken.DecryptionKeyId));
        Parameters = MicrosoftSide.NewParameters(issuerKey, SigningAlgorithms.ES384, microsoftKey);
    }

    /// <summary>The library's validator of the API.</summary>
    internal TokenValidator Validator { get; }

    /// <summary>The API's settings for Microsoft.IdentityModel.</summary>
    internal TokenValidationParameters Parameters { get; }

    /// <summary>Makes both keys.</summary>
    internal static async Task<EncryptionPair> CreateAsync()
    {
        var signingKey = new SharedKey(SigningAlgorithms.ES384);

        return new EncryptionPair(signingKey, await signingKey.ReadPublicPartAsync().ConfigureAwait(false));
    }

    /// <summary>Makes an encrypted token with the library. Microsoft.IdentityModel cannot make one.</summary>
    /// <param name="lifetime">How long the token is valid.</param>
    internal Task<string> MakeAsync(TimeSpan lifetime) =>
        _signingKey.Creator.CreateEncryptedAsync(LibrarySide.Describe(lifetime), _recipient);

    /// <summary>
    /// Shows that both sides open a token with the same result. Where Microsoft.IdentityModel cannot open one, it shows that
    /// only the library does.
    /// </summary>
    /// <param name="token">The encrypted token.</param>
    internal async Task ProveAsync(string token)
    {
        if (MicrosoftSide.OpensEncryptedTokens)
        {
            await SameResult.OfCheckingAsync(Validator, Parameters, token).ConfigureAwait(false);
            return;
        }

        await LibrarySide.CheckAsync(Validator, token).ConfigureAwait(false);
        await SameResult.ShouldRefuseAsync(() => MicrosoftSide.CheckAsync(Parameters, token)).ConfigureAwait(false);
    }
}
