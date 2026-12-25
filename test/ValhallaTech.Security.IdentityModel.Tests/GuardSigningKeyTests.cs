using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests when a signing key is not written, and that it belongs to one key object of the app. Every test first shows the
/// same call with the right input.
/// </summary>
public class GuardSigningKeyTests
{
    /// <summary>A canceled export writes no key.</summary>
    [Theory(DisplayName = "Key export: writes nothing when it was canceled for")]
    [InlineData(false, Label = "the public key")]
    [InlineData(true, Label = "the key with its private part")]
    public async Task Should_ThrowOperationCanceled_When_ExportIsCanceled(bool withPrivatePart)
    {
        using var key = SigningKey.Generate();
        (await ExportAsync(TestContext.Current.CancellationToken)).Should().NotBeEmpty();

        Func<Task> act = () => ExportAsync(new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();

        async Task<string> ExportAsync(CancellationToken ct) =>
            withPrivatePart ? await key.ExportPrivateJwkAsync(ct) : await key.ExportPublicJwkAsync(ct);
    }

    /// <summary>A key that keeps its private part to itself still signs. Asking for that part is not supported.</summary>
    [Fact(DisplayName = "Key export: says that a key does not give out its private part")]
    public async Task Should_ThrowNotSupported_When_KeyKeepsItsPrivatePart()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using ECDsa open = TestKeys.NewP384();
        using var closed = new ClosedKey(open);
        using var openKey = SigningKey.FromECDsa(open, keyId: "open-key");
        using var closedKey = SigningKey.FromECDsa(closed, keyId: "closed-key");
        (await openKey.ExportPrivateJwkAsync(ct)).Should().NotBeEmpty();
        (await closedKey.ExportPublicJwkAsync(ct)).Should().NotBeEmpty();

        Func<Task> act = async () => await closedKey.ExportPrivateJwkAsync(ct);

        await act.Should().ThrowAsync<NotSupportedException>().WithMessage("*closed-key*");
    }

    /// <summary>A key set is written from keys only. A null among them is an error that says so.</summary>
    [Fact(DisplayName = "Key export: refuses a null among the keys of a key set")]
    public async Task Should_NameKeys_When_OneKeyIsNull()
    {
        using var key = SigningKey.Generate();
        (await ExportAsync(key)).Should().NotBeEmpty();

        // The null is the wrong input that this test is about.
        Func<Task> act = () => ExportAsync(key, null!);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("keys");

        static async Task<string> ExportAsync(params TokenKey[] keys) =>
            await TokenKey.ExportPublicKeySetAsync(keys, TestContext.Current.CancellationToken);
    }

    /// <summary>An app may dispose its key object, make another one from the same parts, and sign with that.</summary>
    [Fact(DisplayName = "Signing key: signs with a new key object after an equal one was disposed")]
    public async Task Should_MakeToken_When_EqualKeyObjectWasDisposed()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using ECDsa first = TestKeys.NewP384();
        using var second = ECDsa.Create(first.ExportParameters(includePrivateParameters: true));
        using var firstKey = SigningKey.FromECDsa(first);
        (await MakeTokenAsync(firstKey)).Should().NotBeEmpty();

        first.Dispose();
        using var secondKey = SigningKey.FromECDsa(second);
        string token = await MakeTokenAsync(secondKey);

        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            IssuerKeys = { new JsonWebKey(await secondKey.ExportPublicJwkAsync(ct)) },
        });
        (await validator.CheckAsync(token, ct)).IsValid.Should().BeTrue();

        Task<string> MakeTokenAsync(SigningKey key) =>
            new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key })
                .CreateSignedAsync(new TokenDescription { Audience = TestToken.Audience }, ct);
    }

    /// <summary>Signs with a key and gives out its public part only, as a key in a key store does.</summary>
    /// <param name="key">The key. It stays the test's to dispose.</param>
    private sealed class ClosedKey(ECDsa key) : ECDsa
    {
        /// <inheritdoc/>
        public override int KeySize => key.KeySize;

        /// <inheritdoc/>
        public override ECParameters ExportParameters(bool includePrivateParameters) => includePrivateParameters
            ? throw new CryptographicException("The key store keeps the private part.")
            : key.ExportParameters(includePrivateParameters: false);

        /// <inheritdoc/>
        public override byte[] SignHash(byte[] hash) => key.SignHash(hash);

        /// <inheritdoc/>
        public override bool VerifyHash(byte[] hash, byte[] signature) => key.VerifyHash(hash, signature);
    }
}
