using System;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>Uses the library as an app does.</summary>
internal static class LibrarySide
{
    /// <summary>Describes the good token. An app does this for each token.</summary>
    /// <param name="lifetime">How long the token is valid.</param>
    internal static TokenDescription Describe(TimeSpan lifetime) => new()
    {
        Audience = GoodToken.Audience,
        Subject = GoodToken.Subject,
        Lifetime = lifetime,
    };

    /// <summary>Makes a token creator that may use every house algorithm.</summary>
    /// <param name="key">The key that signs.</param>
    internal static TokenCreator NewCreator(SigningKey key) => new(new TokenCreatorOptions
    {
        Issuer = GoodToken.Issuer,
        SigningKey = key,
        AllowES512 = true,
        AllowMLDsa = MLDsa.IsSupported,
    });

    /// <summary>Makes a validator for house tokens that has the issuer's key.</summary>
    /// <param name="issuerKey">The public key of the issuer.</param>
    /// <param name="decryptionKey">The API's decryption key, or null when it takes signed tokens only.</param>
    internal static TokenValidator NewValidator(JsonWebKey issuerKey, DecryptionKey? decryptionKey = null)
    {
        var options = new TokenValidatorOptions
        {
            Issuer = GoodToken.Issuer,
            Audience = GoodToken.Audience,
            AllowES512 = true,
            AllowMLDsa = MLDsa.IsSupported,
            IssuerKeys = { issuerKey },
        };
        if (decryptionKey is not null)
        {
            options.DecryptionKeys.Add(decryptionKey);
        }

        return new TokenValidator(options);
    }

    /// <summary>Makes a validator that accepts the RSA-signed tokens of an outside provider.</summary>
    /// <param name="providerKey">The public key of the provider.</param>
    /// <param name="algorithm">The algorithm of the provider.</param>
    internal static TokenValidator NewValidatorForProvider(JsonWebKey providerKey, string algorithm) =>
        new(new TokenValidatorOptions
        {
            Issuer = "https://own-issuer.test",
            Audience = GoodToken.Audience,
            OutsideProviders = { new OutsideProvider(GoodToken.Issuer, algorithm) { Keys = { providerKey } } },
        });

    /// <summary>Checks a token and gives its identity.</summary>
    /// <param name="validator">The validator.</param>
    /// <param name="token">The token.</param>
    /// <exception cref="InvalidOperationException">The token was refused.</exception>
    internal static async Task<ClaimsIdentity> CheckAsync(TokenValidator validator, string token)
    {
        TokenCheckResult result = await validator.CheckAsync(token).ConfigureAwait(false);

        return result.Identity ?? throw new InvalidOperationException($"The library refused a token. {result.Error}");
    }
}
