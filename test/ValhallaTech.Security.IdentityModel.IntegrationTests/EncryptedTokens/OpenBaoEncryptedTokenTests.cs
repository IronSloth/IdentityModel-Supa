using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>Encrypted tokens whose signed token inside is signed with a key in OpenBao.</summary>
public class OpenBaoEncryptedTokenTests(OpenBaoHost openBao)
{
    private const string DecryptionKeyId = "enc-1";

    /// <summary>An API with the decryption key and the published keys of the OpenBao key accepts the token.</summary>
    [Fact(DisplayName = "Encrypted token signed in OpenBao: is accepted")]
    public async Task Should_AcceptTheToken_When_OpenBaoSignsItAndItIsEncrypted()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync("encrypted-accepted", "ecdsa-p384", cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        using var apiKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        string token = await MakeEncryptedTokenAsync(app.NewCreator("encrypted-accepted"), apiKey);
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(apiKey, DecryptionKeyId);
        using var issuers = new TestIssuers();
        TokenValidator validator = await CreateValidatorAsync(app, "encrypted-accepted", decryptionKey, issuers);

        TokenCheckResult result = await validator.CheckAsync(token, cancellationToken);

        token.Split('.').Should().HaveCount(5, "the token must be an encrypted one");
        result.IsValid.Should().BeTrue("the API must accept the token (error: {0})", result.Error);
        string? subject = result.Identity?.FindFirst("sub")?.Value;
        subject.Should().Be(TokenScenario.Subject);
    }

    /// <summary>The same API refuses the token once one bit of its tag is different.</summary>
    [Fact(DisplayName = "Encrypted token signed in OpenBao: is refused with a changed tag")]
    public async Task Should_RefuseTheToken_When_ItsTagIsChanged()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync("encrypted-changed", "ecdsa-p384", cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        using var apiKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        string token = await MakeEncryptedTokenAsync(app.NewCreator("encrypted-changed"), apiKey);
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(apiKey, DecryptionKeyId);
        using var issuers = new TestIssuers();
        TokenValidator validator = await CreateValidatorAsync(app, "encrypted-changed", decryptionKey, issuers);
        TokenCheckResult control = await validator.CheckAsync(token, cancellationToken);
        control.IsValid.Should().BeTrue("the unchanged token is the control (error: {0})", control.Error);
        string[] parts = token.Split('.');
        byte[] tag = Base64Url.DecodeFromChars(parts[4]);
        tag[0] ^= 1;
        parts[4] = Base64Url.EncodeToString(tag);

        TokenCheckResult result = await validator.CheckAsync(string.Join('.', parts), cancellationToken);

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
    }

    /// <summary>While OpenBao is stopped, the app gets a clear error and no token.</summary>
    [Fact(DisplayName = "Encrypted token signed in OpenBao: is not made while OpenBao is out of reach")]
    public async Task Should_MakeNoToken_When_OpenBaoIsOutOfReach()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        await server.CreateKeyAsync("signer", "ecdsa-p384", cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        using var apiKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        TokenCreator creator = app.NewCreator("signer");
        (await MakeEncryptedTokenAsync(creator, apiKey)).Should().NotBeEmpty("the setup must work as the control");

        await server.StopAsync();
        Func<Task> act = () => MakeEncryptedTokenAsync(creator, apiKey);

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*OpenBao*");
    }

    private static async Task<string> MakeEncryptedTokenAsync(TokenCreator creator, ECDiffieHellman apiKey)
    {
        using ECDiffieHellmanPublicKey publicKey = apiKey.PublicKey;

        return await creator.CreateEncryptedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            EncryptionKey.FromECDiffieHellman(publicKey, DecryptionKeyId),
            TestContext.Current.CancellationToken);
    }

    private static async Task<TokenValidator> CreateValidatorAsync(
        OpenBaoApp app,
        string keyName,
        DecryptionKey decryptionKey,
        TestIssuers issuers)
    {
        string keySet = await TokenKey.ExportPublicKeySetAsync(
            [app.AddKey(keyName)],
            TestContext.Current.CancellationToken);
        foreach (JsonObject key in OpenBaoApp.KeysOf(keySet))
        {
            issuers.Publish(TokenScenario.Issuer, key);
        }

        var options = new TokenValidatorOptions
        {
            Issuer = TokenScenario.Issuer,
            Audience = TokenScenario.Audience,
            BackchannelHttpHandler = issuers,
        };
        options.DecryptionKeys.Add(decryptionKey);

        return new TokenValidator(options, app.Clock);
    }
}
