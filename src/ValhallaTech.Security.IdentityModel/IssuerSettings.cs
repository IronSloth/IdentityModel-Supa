using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>What the app set for one issuer. It has the same form for the main issuer and for an outside provider.</summary>
/// <param name="Issuer">The issuer, exactly as its tokens write it.</param>
/// <param name="Algorithms">The algorithms that the issuer may use.</param>
/// <param name="TokenType">The exact type of its tokens, or null for access tokens.</param>
/// <param name="Keys">The keys that the app gave.</param>
/// <param name="KeysSetting">The name of the setting that holds <paramref name="Keys"/>.</param>
/// <param name="MetadataAddress">The address of its metadata document, or null for the usual one.</param>
internal sealed record IssuerSettings(
    string Issuer,
    IReadOnlySet<string> Algorithms,
    string? TokenType,
    ICollection<JsonWebKey> Keys,
    string KeysSetting,
    string? MetadataAddress)
{
    /// <summary>Takes the settings of the main issuer.</summary>
    internal static IssuerSettings OfMainIssuer(string issuer, TokenValidatorOptions options) => new(
        issuer,
        AllowedHouseAlgorithms(options),
        options.TokenType,
        options.IssuerKeys,
        nameof(options.IssuerKeys),
        options.MetadataAddress);

    /// <summary>Takes the settings of an outside provider.</summary>
    /// <exception cref="ArgumentException">The entry is null. The message names the setting that holds it.</exception>
    internal static IssuerSettings OfOutsideProvider(OutsideProvider provider) => provider is null
        ? throw new ArgumentException($"{nameof(TokenValidatorOptions.OutsideProviders)} holds an entry that is null.")
        : new IssuerSettings(
            provider.Issuer,
            new HashSet<string> { provider.Algorithm },
            provider.TokenType,
            provider.Keys,
            nameof(provider.Keys),
            provider.MetadataAddress);

    /// <summary>Checks and copies the settings.</summary>
    /// <exception cref="ArgumentException">A setting is not allowed, or contradicts another one. The message names it.</exception>
    internal TrustedIssuer Build(string audience, HttpClient client, TimeProvider clock)
    {
        if (TokenType is not null && string.IsNullOrWhiteSpace(TokenType))
        {
            throw new ArgumentException($"The token type of the issuer '{Issuer}' ({nameof(TokenType)}) must not be empty.");
        }

        Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> readKeys = Keys.Count > 0
            ? UseGivenKeys()
            : new PublishedKeySet(client, Issuer, FindMetadata(), Algorithms, clock).ReadAsync;
        return new TrustedIssuer(Issuer, audience, TokenType, readKeys, clock);
    }

    /// <summary>An app's choice counts only where the platform supports the algorithm.</summary>
    private static HashSet<string> AllowedHouseAlgorithms(TokenValidatorOptions options)
    {
        HashSet<string> algorithms = [SigningAlgorithms.ES384];
        if (options.AllowES512)
        {
            algorithms.Add(SigningAlgorithms.ES512);
        }

        if (options.AllowMLDsa && options.MLDsaIsSupported)
        {
            algorithms.Add(SigningAlgorithms.MLDsa65);
            algorithms.Add(SigningAlgorithms.MLDsa87);
        }

        return algorithms;
    }

    private Func<Task<IReadOnlyDictionary<string, IssuerKey>?>> UseGivenKeys()
    {
        if (MetadataAddress is not null)
        {
            throw new ArgumentException(
                $"{KeysSetting} and {nameof(MetadataAddress)} are both set for the issuer '{Issuer}'. Only one is allowed.");
        }

        if (!JwkReader.TryReadGiven(Keys, Algorithms, out IReadOnlyDictionary<string, IssuerKey> keys, out string? error))
        {
            throw new ArgumentException($"{KeysSetting} of the issuer '{Issuer}' cannot be used. {error}");
        }

        return () => Task.FromResult<IReadOnlyDictionary<string, IssuerKey>?>(keys);
    }

    private Uri FindMetadata()
    {
        // OpenID Connect Discovery takes a slash at the end of the issuer away first.
        string address = MetadataAddress ?? $"{Issuer.TrimEnd('/')}/.well-known/openid-configuration";
        string setting = MetadataAddress is null ? nameof(Issuer) : nameof(MetadataAddress);

        return PublishedKeySet.IsHttpsAddress(address, out Uri uri)
            ? uri
            : throw new ArgumentException(
                $"{setting} must be an https address for the issuer '{Issuer}', because its keys are read from there.");
    }
}
