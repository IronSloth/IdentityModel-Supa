using System;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: openbao-signing
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>openbao-signing</c>.</summary>
/// <param name="openBao">Starts the OpenBao server.</param>
[Trait("AC", "AC-60")]
public class OpenBaoSigningTests(OpenBaoHost openBao)
{
    /// <summary>A real OpenBao server signs the token, and the published key set is enough to check it.</summary>
    [Fact(DisplayName = "AC-60 readme example openbao-signing: signs in OpenBao and publishes the public key")]
    public async Task Should_MakeATokenThatThePublishedKeyChecks_When_OpenBaoHoldsTheKey()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        await server.CreateKeyAsync("tokens", "ecdsa-p384", cancellationToken);
        string tokenFile = Path.Combine(server.Folder, "app-token");
        await File.WriteAllTextAsync(tokenFile, await server.CreateAppTokenAsync(cancellationToken) + "\n", cancellationToken);

        (string token, string keySet) = await RunAsync(
            $"--OpenBao:Address={server.Address}",
            "--OpenBao:KeyName=tokens",
            $"--OpenBao:TokenFile={tokenFile}",
            "--Tokens:Issuer=https://login.example.com");

        using var issuers = new TestIssuers();
        foreach (JsonObject key in OpenBaoApp.KeysOf(keySet))
        {
            issuers.Publish("https://login.example.com", key);
        }

        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",
            BackchannelHttpHandler = issuers,
        });
        TokenCheckResult result = await validator.CheckAsync(token, cancellationToken);
        result.IsValid.Should().BeTrue("the error is {0}", result.Error);
    }

    private static async Task<(string Token, string KeySet)> RunAsync(params string[] args)
    {
        #region example: openbao-signing
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        string tokenFile = builder.Configuration["OpenBao:TokenFile"]
            ?? throw new InvalidOperationException("The setting OpenBao:TokenFile is missing.");

        // OpenBao made this ecdsa-p384 key, and signs with it. The private part never leaves OpenBao.
        using var signingKey = new OpenBaoSigningKey(new OpenBaoOptions
        {
            Address = builder.Configuration.GetValue<Uri>("OpenBao:Address"),
            KeyName = builder.Configuration["OpenBao:KeyName"],

            // An OpenBao Agent keeps a fresh token in this file. The token may only read this key and sign with it.
            GetToken = async ct => (await File.ReadAllTextAsync(tokenFile, ct)).Trim(),
        });
        var creator = new TokenCreator(new TokenCreatorOptions
        {
            Issuer = builder.Configuration["Tokens:Issuer"],
            SigningKey = signingKey,
        });
        string token = await creator.CreateSignedAsync(new TokenDescription
        {
            Audience = "https://orders.example.com",
            Subject = "user-1",
        });

        // Publish this at the issuer's jwks_uri, and make it again for each request. It holds the public part of each key
        // version that still counts.
        string keySet = await TokenKey.ExportPublicKeySetAsync([signingKey]);
        #endregion

        return (token, keySet);
    }
}
