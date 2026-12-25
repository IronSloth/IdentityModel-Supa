using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;
#region example: choice-private-export
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>choice-private-export</c>.</summary>
[Trait("AC", "AC-60")]
public class ChoicePrivateExportTests
{
    /// <summary>The example saves a new key as a secret, and loads the same key from the configuration.</summary>
    [Fact(DisplayName = "AC-60 readme example choice-private-export: loads the key that it saved")]
    public async Task Should_LoadTheSameKey_When_TheExampleSavedIt()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        var secrets = new Dictionary<string, string?>();
        Task SaveSecretAsync(string name, string value, CancellationToken ct)
        {
            secrets.Add(name, value);

            return Task.CompletedTask;
        }

        string publicKey = await StoredSigningKey.CreateAsync(SaveSecretAsync, cancellationToken);
        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(secrets).Build();
        using SigningKey loaded = StoredSigningKey.Load(configuration);

        (await loaded.ExportPublicJwkAsync(cancellationToken)).Should().Be(publicKey);
    }
}

#region example: choice-private-export
internal static class StoredSigningKey
{
    private const string SecretName = "Tokens:SigningKey";

    // Run this once for each new key. saveSecretAsync writes to the app's secret store, such as a vault.
    public static async Task<string> CreateAsync(
        Func<string, string, CancellationToken, Task> saveSecretAsync,
        CancellationToken cancellationToken)
    {
        using var key = SigningKey.Generate();

        // This text holds the private key. Never log, publish or commit it.
        string privateKey = await key.ExportPrivateJwkAsync(cancellationToken);
        await saveSecretAsync(SecretName, privateKey, cancellationToken);

        // APIs get only this public part.
        return await key.ExportPublicJwkAsync(cancellationToken);
    }

    // Run this at every start. The app's configuration reads the key from the secret store.
    public static SigningKey Load(IConfiguration configuration)
    {
        string privateKey = configuration[SecretName]
            ?? throw new InvalidOperationException($"The setting {SecretName} is missing.");

        return SigningKey.FromJsonWebKey(new JsonWebKey(privateKey));
    }
}
#endregion
