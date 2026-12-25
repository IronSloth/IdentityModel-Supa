using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests what <see cref="OpenBaoSigningKey"/> and <see cref="TokenCreator"/> do with the app's credential and with the
/// answers of OpenBao, for cases that the real program does not give. They include row E-19 of the plan's table.
/// </summary>
public class OpenBaoExchangeTests
{
    /// <summary>What the app's function gives when it has no credential.</summary>
    private static readonly Dictionary<string, string?> s_noCredential = new()
    {
        ["null"] = null,
        ["empty text"] = string.Empty,
        ["spaces"] = "  ",
    };

    /// <summary>Signatures that OpenBao must not give for a P-384 key.</summary>
    private static readonly Dictionary<string, string> s_wrongSignatures = new()
    {
        ["another form"] = TestKeys.Encode(new byte[96]),
        ["another length"] = OpenBaoAnswers.SignatureText(1, new byte[95]),
        ["another version"] = OpenBaoAnswers.SignatureText(2, new byte[96]),
    };

    /// <summary>One row for each way to have no credential.</summary>
    public static IEnumerable<TheoryDataRow<string>> NoCredential => TestRows.Named(s_noCredential.Keys);

    /// <summary>One row for each wrong signature.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongSignatures => TestRows.Named(s_wrongSignatures.Keys);

    /// <summary>Whether this machine can check the rows for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>Without a credential from the app, nothing is sent and no token is made.</summary>
    [Theory(DisplayName = "E-19 OpenBao: makes no token when the credential of the app is")]
    [MemberData(nameof(NoCredential))]
    public async Task Should_NameOpenBao_When_TheAppGivesNoCredential(string name)
    {
        using var good = new StandInOpenBao();
        (await MakeTokenAsync(good.NewOptions())).Should().NotBeEmpty();
        using var openBao = new StandInOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        options.GetToken = _ => ValueTask.FromResult(s_noCredential[name]!); // Null is one of the wrong inputs.

        Func<Task> act = () => MakeTokenAsync(options);

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain("OpenBao");
        openBao.Addresses.Should().BeEmpty();
    }

    /// <summary>A signature of the wrong form, length or version makes no token.</summary>
    [Theory(DisplayName = "E-19 OpenBao: makes no token from a signature of")]
    [MemberData(nameof(WrongSignatures))]
    public async Task Should_NameOpenBao_When_TheSignatureIsWrong(string name)
    {
        using var openBao = new StandInOpenBao();
        (await MakeTokenAsync(openBao.NewOptions())).Should().NotBeEmpty();
        openBao.SignatureText = s_wrongSignatures[name];

        Func<Task> act = () => MakeTokenAsync(openBao.NewOptions());

        Exception error = (await act.Should().ThrowAsync<Exception>()).Which;
        error.Message.Should().Contain("OpenBao");
        error.ToString().Should().NotContain(StandInOpenBao.Credential);
    }

    /// <summary>
    /// When OpenBao refuses to sign with a kept version, the library reads the key again and asks once more. It does not
    /// go on after that.
    /// </summary>
    [Fact(DisplayName = "OpenBao key: asks once more and not more often when OpenBao refuses to sign")]
    public async Task Should_AskOnceMore_When_OpenBaoKeepsRefusing()
    {
        using var openBao = new StandInOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions(), new TestClock(TestClock.s_noon));
        TokenCreator creator = CreatorFor(key);
        (await MakeTokenAsync(creator)).Should().NotBeEmpty();
        openBao.OnSign = _ => Task.FromResult(HttpStatusCode.InternalServerError);

        Func<Task> act = () => MakeTokenAsync(creator);

        Exception error = (await act.Should().ThrowAsync<Exception>()).Which;
        error.Message.Should().Contain("OpenBao");
        error.ToString().Should().NotContain(StandInOpenBao.Credential);
        openBao.Reads.Should().Be(2, "the key was read for the first token, and again after the first refusal");
        openBao.Signs.Should().Be(3, "the first token took one request, and the second one two");
    }

    /// <summary>A caller that cancels while OpenBao signs gets its cancellation, and no token.</summary>
    [Fact(DisplayName = "OpenBao key: stops waiting for a signature when the caller cancels")]
    public async Task Should_ThrowOperationCanceled_When_TheCallerCancelsWhileOpenBaoSigns()
    {
        using var openBao = new StandInOpenBao();
        (await MakeTokenAsync(openBao.NewOptions())).Should().NotBeEmpty();
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        openBao.OnSign = async ct =>
        {
            await cancellation.CancelAsync();
            await Task.Delay(Timeout.Infinite, ct);
            return HttpStatusCode.OK;
        };

        Func<Task> act = () => MakeTokenAsync(openBao.NewOptions(), ct: cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>
    /// The library learns the kind of the key only from OpenBao, so it checks the app's choices for each token. Without
    /// the choice, OpenBao is not asked to sign.
    /// </summary>
    [Fact(DisplayName = "OpenBao key: makes no ES512 token without the choice for it")]
    public Task Should_NameTheChoice_When_AP521KeyIsNotAllowed() =>
        ShouldNeedChoiceAsync(SigningAlgorithms.ES512, nameof(TokenCreatorOptions.AllowES512));

    /// <summary>The same for the two kinds of ML-DSA key.</summary>
    [Theory(
        DisplayName = "OpenBao key: makes no token without the choice for",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    [InlineData(SigningAlgorithms.MLDsa65, Label = "ML-DSA-65")]
    [InlineData(SigningAlgorithms.MLDsa87, Label = "ML-DSA-87")]
    public Task Should_NameTheChoice_When_AnMLDsaKeyIsNotAllowed(string algorithm) =>
        ShouldNeedChoiceAsync(algorithm, nameof(TokenCreatorOptions.AllowMLDsa));

    /// <summary>
    /// On a platform without ML-DSA, a key in OpenBao gives the same clear error as a local one, and no token.
    /// </summary>
    [Theory(
        DisplayName = "OpenBao key: makes no token on a platform without",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    [InlineData(SigningAlgorithms.MLDsa65, Label = "ML-DSA-65")]
    [InlineData(SigningAlgorithms.MLDsa87, Label = "ML-DSA-87")]
    public async Task Should_SayNotSupported_When_ThePlatformHasNoMLDsa(string algorithm)
    {
        using var openBao = new StandInOpenBao(algorithm);
        (await MakeTokenAsync(openBao.NewOptions())).Should().NotBeEmpty();

        Func<Task> act = () => MakeTokenAsync(openBao.NewOptions(), options => options.MLDsaIsSupported = false);

        (await act.Should().ThrowAsync<PlatformNotSupportedException>())
            .Which.Message.Should().Contain(algorithm).And.Contain("not supported");
    }

    /// <summary>Until the key was read, nobody knows its algorithm, and asking for it is an error that names the key.</summary>
    [Fact(DisplayName = "OpenBao key: knows its algorithm only after it was read")]
    public async Task Should_NameTheKey_When_ItsAlgorithmIsAskedForTooEarly()
    {
        using var openBao = new StandInOpenBao();
        using var key = new OpenBaoSigningKey(openBao.NewOptions());

        Func<string> act = () => key.Algorithm;

        act.Should().Throw<InvalidOperationException>().Which.Message.Should().Contain(StandInOpenBao.KeyName);
        await key.ExportPublicJwkAsync(TestContext.Current.CancellationToken);
        key.Algorithm.Should().Be(SigningAlgorithms.ES384);
    }

    /// <summary>When OpenBao gives no usable key, the error of an export names OpenBao and the key.</summary>
    [Fact(DisplayName = "OpenBao key: exports nothing when OpenBao does not have the key")]
    public async Task Should_NameOpenBaoAndTheKey_When_AnExportFindsNoKey()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var openBao = new StandInOpenBao();
        using var goodKey = new OpenBaoSigningKey(openBao.NewOptions());
        (await goodKey.ExportPublicJwkAsync(ct)).Should().NotBeEmpty();
        OpenBaoOptions options = openBao.NewOptions();
        options.KeyName = "missing-key";
        using var key = new OpenBaoSigningKey(options);

        Func<Task> act = async () => await key.ExportPublicJwkAsync(ct);

        (await act.Should().ThrowAsync<InvalidOperationException>())
            .Which.Message.Should().Contain("OpenBao").And.Contain("missing-key");
    }

    private static async Task ShouldNeedChoiceAsync(string algorithm, string choice)
    {
        using var openBao = new StandInOpenBao(algorithm);
        (await MakeTokenAsync(openBao.NewOptions())).Should().NotBeEmpty();
        int signsBefore = openBao.Signs;

        Func<Task> act = () => MakeTokenAsync(openBao.NewOptions(), options =>
        {
            options.AllowES512 = false;
            options.AllowMLDsa = false;
        });

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain(algorithm).And.Contain(choice);
        openBao.Signs.Should().Be(signsBefore);
    }

    /// <summary>Makes a token with a key that the library has not read yet.</summary>
    private static async Task<string> MakeTokenAsync(
        OpenBaoOptions options,
        Action<TokenCreatorOptions>? change = null,
        CancellationToken? ct = null)
    {
        using var key = new OpenBaoSigningKey(options);

        return await MakeTokenAsync(CreatorFor(key, change), ct);
    }

    private static Task<string> MakeTokenAsync(TokenCreator creator, CancellationToken? ct = null) =>
        creator.CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" },
            ct ?? TestContext.Current.CancellationToken);

    /// <summary>Makes a creator with every named choice made, unless the test changes that.</summary>
    private static TokenCreator CreatorFor(OpenBaoSigningKey key, Action<TokenCreatorOptions>? change = null)
    {
        var options = new TokenCreatorOptions
        {
            Issuer = TestToken.Issuer,
            SigningKey = key,
            AllowES512 = true,
            AllowMLDsa = true,
        };
        change?.Invoke(options);

        return new TokenCreator(options);
    }
}
