using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// What one test of encrypted tokens starts from: everything in a <see cref="TokenScenario"/>, and the API's decryption
/// key. Each test makes its own, so tests share nothing.
/// </summary>
internal sealed class EncryptedScenario : IAsyncDisposable
{
    /// <summary>The <c>kid</c> of the API's decryption key.</summary>
    public const string KeyId = "enc-1";

    private readonly DecryptionKey _decryptionKey;
    private readonly List<EncryptedTokenChecker> _checkers = [];

    /// <summary>Makes the API's key, and hands it to the library.</summary>
    public EncryptedScenario()
    {
        _decryptionKey = DecryptionKey.FromECDiffieHellman(ApiKey, KeyId);
        AgreementsWhenBuilt = ApiKey.Agreements;
    }

    /// <summary>The clock, the issuers, their keys, and the good signed token.</summary>
    public TokenScenario Signed { get; } = new();

    /// <summary>The API's key pair, which counts its key agreements.</summary>
    public CountingKey ApiKey { get; } = new();

    /// <summary>The count when the library had taken the key, because taking it may need an agreement.</summary>
    public int AgreementsWhenBuilt { get; }

    /// <summary>The good signed token.</summary>
    public string GoodToken() => Signed.GoodToken().SignedBy(Signed.K1);

    /// <summary>The good encrypted token: the good signed token, encrypted to the API with the house pair.</summary>
    public string GoodEncryptedToken() => new TestEnvelope(ApiKey, KeyId).Seal(GoodToken());

    /// <summary>The public part of the API's key, as the library takes it.</summary>
    public EncryptionKey PublicKey()
    {
        using ECDiffieHellmanPublicKey key = ApiKey.PublicKey;

        return EncryptionKey.FromECDiffieHellman(key, KeyId);
    }

    /// <summary>The settings of the test API, with its decryption key.</summary>
    public void Configure(TokenValidatorOptions options)
    {
        Signed.Configure(options);
        options.DecryptionKeys.Add(_decryptionKey);
    }

    /// <summary>Starts a checker, and shows with the good encrypted token that its setup works.</summary>
    /// <param name="route">The route.</param>
    /// <param name="configure">Changes the settings of the test API, or null.</param>
    public async Task<EncryptedTokenChecker> StartAsync(Route route, Action<TokenValidatorOptions>? configure = null)
    {
        EncryptedTokenChecker checker = await StartWithoutControlAsync(route, Configure + configure);
        await checker.ShouldAcceptAsync(GoodEncryptedToken(), "the good encrypted token as the control");

        return checker;
    }

    /// <summary>Starts a checker with other settings than those of the test API.</summary>
    /// <param name="route">The route.</param>
    /// <param name="configure">All the settings.</param>
    public async Task<EncryptedTokenChecker> StartWithoutControlAsync(Route route, Action<TokenValidatorOptions> configure)
    {
        EncryptedTokenChecker checker = await EncryptedTokenChecker.StartAsync(route, configure, Signed.Clock);
        _checkers.Add(checker);

        return checker;
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (EncryptedTokenChecker checker in _checkers)
        {
            await checker.DisposeAsync();
        }

        _decryptionKey.Dispose();
        ApiKey.Dispose();
        await Signed.DisposeAsync();
    }
}
