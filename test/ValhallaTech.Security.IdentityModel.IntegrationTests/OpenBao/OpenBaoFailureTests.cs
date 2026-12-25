using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using AwesomeAssertions.Specialized;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.OpenBao;

/// <summary>
/// AC-33: when OpenBao cannot sign, the app gets a clear error and no token. Each test first makes a token with the same
/// setup in its right form, and shows at the end that it was a good one.
/// </summary>
[Trait("AC", "AC-33")]
public class OpenBaoFailureTests(OpenBaoHost openBao)
{
    /// <summary>For each row, OpenBao's name of a kind of key that is not on the house list. Null means no key.</summary>
    private static readonly Dictionary<string, string?> s_keys = new()
    {
        ["the key does not exist"] = null,
        ["the key is P-256"] = "ecdsa-p256",
        ["the key is Ed25519"] = "ed25519",
        ["the key is RSA-3072"] = "rsa-3072",
    };

    /// <summary>One case per key.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeyRows => TestRows.Once("AC-33", s_keys.Keys);

    /// <summary>
    /// While OpenBao is stopped, no token is made, whether the library has read the key before or not. The same objects
    /// make tokens again when OpenBao is back.
    /// </summary>
    [Fact(DisplayName = "AC-33: OpenBao is stopped and then started again")]
    public async Task Should_MakeNoToken_When_OpenBaoIsStopped()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        await server.CreateKeyAsync("signer", "ecdsa-p384", cancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        TokenCreator used = app.NewCreator("signer");
        TokenCreator unused = app.NewCreator("signer");
        string before = await OpenBaoApp.MakeTokenAsync(used);

        await server.StopAsync();

        await ShouldFailAsync(used, "OpenBao", app.Credential);
        await ShouldFailAsync(unused, "OpenBao", app.Credential);

        await server.StartAsync(cancellationToken);

        string[] tokens = [before, await OpenBaoApp.MakeTokenAsync(used), await OpenBaoApp.MakeTokenAsync(unused)];
        await ShouldAllBeAcceptedAsync(app, "signer", tokens);
    }

    /// <summary>
    /// With a credential that OpenBao refuses, no token is made, whether the library has read the key before or not. The
    /// library asks the app for the credential again, so a good one works at once.
    /// </summary>
    [Fact(DisplayName = "AC-33: OpenBao refuses the credential")]
    public async Task Should_MakeNoToken_When_OpenBaoRefusesTheCredential()
    {
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync("refused-credential", "ecdsa-p384", TestContext.Current.CancellationToken);
        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        TokenCreator used = app.NewCreator("refused-credential");
        TokenCreator unused = app.NewCreator("refused-credential");
        string before = await OpenBaoApp.MakeTokenAsync(used);
        string goodCredential = app.Credential;

        app.Credential = "s.ThisCredentialIsUnknown";

        await ShouldFailAsync(used, "OpenBao", app.Credential);
        await ShouldFailAsync(unused, "OpenBao", app.Credential);

        app.Credential = goodCredential;

        string[] tokens = [before, await OpenBaoApp.MakeTokenAsync(used), await OpenBaoApp.MakeTokenAsync(unused)];
        await ShouldAllBeAcceptedAsync(app, "refused-credential", tokens);
    }

    /// <summary>A key that is missing, or is not of a house kind, makes no token, and the error names it.</summary>
    [Theory]
    [MemberData(nameof(KeyRows))]
    public async Task Should_NameTheKey_When_ItCannotSignHouseTokens(string row)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        string wrongKey = $"wrong-{s_keys[row] ?? "missing"}";
        string rightKey = $"right-beside-{wrongKey}";
        await server.CreateKeyAsync(rightKey, "ecdsa-p384", cancellationToken);
        if (s_keys[row] is { } type)
        {
            await server.CreateKeyAsync(wrongKey, type, cancellationToken);
        }

        using OpenBaoApp app = await OpenBaoApp.CreateAsync(server);
        string control = await OpenBaoApp.MakeTokenAsync(app.NewCreator(rightKey));

        await ShouldFailAsync(app.NewCreator(wrongKey), wrongKey, app.Credential);

        await ShouldAllBeAcceptedAsync(app, rightKey, control);
    }

    /// <summary>When the caller cancels after 2 seconds without an answer, the cancellation comes within 5 seconds.</summary>
    [Fact(DisplayName = "AC-33: OpenBao accepts the connection and never answers and the caller cancels after 2 seconds")]
    public async Task Should_StopWaiting_When_TheCallerCancels()
    {
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        Task<TcpClient> connection = silent.AcceptTcpClientAsync(TestContext.Current.CancellationToken).AsTask();
        using var app = new OpenBaoApp(new Uri($"http://{silent.LocalEndpoint}"), "s.CredentialForNoServer");
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        Task<string> making = OpenBaoApp.MakeTokenUntilCanceledAsync(app.NewCreator("signer"), cancellation.Token);
        await Task.Delay(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        making.IsCompleted.Should().BeFalse("OpenBao has not answered, so there is no token and no error yet");
        await cancellation.CancelAsync();

        Func<Task> act = () => making;
        ExceptionAssertions<OperationCanceledException> error =
            await act.Should().ThrowWithinAsync<OperationCanceledException>(TimeSpan.FromSeconds(5));
        error.Which.ToString().Should().NotContain(app.Credential);
        connection.IsCompletedSuccessfully.Should().BeTrue("the library was waiting for this server");
        (await connection).Dispose();
    }

    /// <summary>Asserts that no token is made, that the error contains a text, and that it has no credential in it.</summary>
    private static async Task ShouldFailAsync(TokenCreator creator, string text, string credential)
    {
        Func<Task> act = () => OpenBaoApp.MakeTokenAsync(creator);

        Exception error = (await act.Should().ThrowAsync<Exception>()).Which;
        error.Should().NotBeAssignableTo<OperationCanceledException>("nobody canceled");
        error.Message.Should().Contain(text);

        // This is the message, the stack and every inner error.
        error.ToString().Should().NotContain(credential);
    }

    private static async Task ShouldAllBeAcceptedAsync(OpenBaoApp app, string keyName, params string[] tokens)
    {
        string keySet = await TokenKey.ExportPublicKeySetAsync(
            [app.AddKey(keyName)],
            TestContext.Current.CancellationToken);
        JsonObject[] published = OpenBaoApp.KeysOf(keySet);
        foreach (string token in tokens)
        {
            await app.ShouldBeAcceptedAsync(token, published);
        }
    }
}
