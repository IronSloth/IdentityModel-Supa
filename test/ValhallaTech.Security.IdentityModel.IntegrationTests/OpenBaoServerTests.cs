using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>
/// Checks the OpenBao server that the tests use: that it really runs, that it cleans up, and that a problem with it is
/// told clearly. No test here uses the library.
/// </summary>
public class OpenBaoServerTests(OpenBaoHost openBao)
{
    /// <summary>The first version that the library supports.</summary>
    private static readonly Version s_firstVersion = new(2, 7, 4);

    /// <summary>A server runs in the right version, writes its audit file, and leaves nothing behind.</summary>
    [Fact(DisplayName = "OpenBao server: runs in version 2.7.4 or later and records requests and leaves nothing behind")]
    public async Task Should_RunAndLeaveNothing_When_AServerIsStartedAndDisposed()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        int processId;
        try
        {
            processId = server.ProcessId!.Value; // It has just been started.
            await server.CreateKeyAsync("key", "ecdsa-p384", cancellationToken);

            IReadOnlyList<AuditedRequest> audit = await server.ReadAuditAsync(cancellationToken);

            server.Version.Should().BeGreaterThanOrEqualTo(s_firstVersion);
            TestContext.Current.TestOutputHelper?.WriteLine($"OpenBao {server.Version}, {audit.Count} audited requests");
            audit.Should().Contain(new AuditedRequest(IsFromTheTests: true, "update", "transit/keys/key"));
            Directory.Exists(server.Folder).Should().BeTrue();
        }
        finally
        {
            await server.DisposeAsync();
        }

        Directory.Exists(server.Folder).Should().BeFalse();
        Func<Process> findProcess = () => Process.GetProcessById(processId);
        findProcess.Should().Throw<ArgumentException>("no process has this ID anymore");
    }

    /// <summary>A server that was stopped has its keys again when it is started again.</summary>
    [Fact(DisplayName = "OpenBao server: keeps its keys and its address when it is started again")]
    public async Task Should_KeepItsKeys_When_ItIsStartedAgain()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using OpenBaoServer server = await openBao.StartServerAsync(cancellationToken);
        await server.CreateKeyAsync("key", "ecdsa-p384", cancellationToken);
        string before = (await server.ReadKeyAsync("key", cancellationToken)).GetProperty("keys").GetRawText();
        Uri address = server.Address;

        await server.StopAsync();
        await server.StartAsync(cancellationToken);

        server.Address.Should().Be(address);
        (await server.ReadKeyAsync("key", cancellationToken)).GetProperty("keys").GetRawText().Should().Be(before);
    }

    /// <summary>The credential of the app can read a key and sign. OpenBao refuses everything else that it asks.</summary>
    [Fact(DisplayName = "OpenBao server: lets the credential of the app only read keys and sign")]
    public async Task Should_RefuseOtherRequests_When_TheAppsCredentialIsUsed()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        OpenBaoServer server = await openBao.GetSharedServerAsync();
        await server.CreateKeyAsync("credential-check", "ecdsa-p384", cancellationToken, isExportable: true);
        using var client = new HttpClient();
        client.DefaultRequestHeaders.Add("X-Vault-Token", await server.CreateAppTokenAsync(cancellationToken));

        (await SendAsync(HttpMethod.Get, "keys/credential-check")).Should().Be(HttpStatusCode.OK);
        (await SendAsync(HttpMethod.Post, "sign/credential-check/sha2-384")).Should().Be(HttpStatusCode.OK);
        (await SendAsync(HttpMethod.Get, "export/signing-key/credential-check")).Should().Be(HttpStatusCode.Forbidden);
        (await SendAsync(HttpMethod.Get, "backup/credential-check")).Should().Be(HttpStatusCode.Forbidden);
        (await SendAsync(HttpMethod.Post, "keys/credential-check/rotate")).Should().Be(HttpStatusCode.Forbidden);

        async Task<HttpStatusCode> SendAsync(HttpMethod method, string path)
        {
            using var request = new HttpRequestMessage(method, new Uri(server.Address, $"/v1/transit/{path}"))
            {
                Content = method == HttpMethod.Post ? new StringContent("""{"input":"YWJj"}""") : null,
            };
            using HttpResponseMessage response = await client.SendAsync(request, cancellationToken);

            return response.StatusCode;
        }
    }

    /// <summary>A program that ends at once is told as a start failure, with what it printed.</summary>
    [Fact(DisplayName = "OpenBao server: says that OpenBao did not start")]
    public async Task Should_SayThatItDidNotStart_When_TheProgramIsNotOpenBao()
    {
        // The .NET host has no command "server", so it prints that and ends.
        Func<Task> act = async () =>
            await (await OpenBaoServer.StartNewAsync("dotnet", TestContext.Current.CancellationToken)).DisposeAsync();

        (await act.Should().ThrowAsync<InvalidOperationException>())
            .WithMessage("OpenBao did not start.*exit code*It printed:*");
    }

    /// <summary>A program that is missing is told as a start failure too.</summary>
    [Fact(DisplayName = "OpenBao server: says that OpenBao did not start when the program is missing")]
    public async Task Should_SayThatItDidNotStart_When_TheProgramIsMissing()
    {
        string missing = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.exe");

        Func<Task> act = async () =>
            await (await OpenBaoServer.StartNewAsync(missing, TestContext.Current.CancellationToken)).DisposeAsync();

        (await act.Should().ThrowAsync<InvalidOperationException>()).WithMessage("OpenBao did not start.*");
    }

    /// <summary>A download that fails is told with its address.</summary>
    [Fact(DisplayName = "OpenBao download: says that the download failed")]
    public Task Should_NameTheAddress_When_TheDownloadFails() =>
        ShouldFailAsync(new HttpResponseMessage(HttpStatusCode.NotFound), "The download of OpenBao from https://github.com/*404*");

    /// <summary>An archive with another hash is told with both hashes, and is never unpacked or kept.</summary>
    [Fact(DisplayName = "OpenBao download: says that the hash is wrong")]
    public Task Should_NameBothHashes_When_TheArchiveHasAnotherHash()
    {
        byte[] content = [1, 2, 3];

        return ShouldFailAsync(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) },
            $"The OpenBao archive from https://github.com/* has the SHA-256 {Convert.ToHexString(SHA256.HashData(content))}, but*expects *");
    }

    private static async Task ShouldFailAsync(HttpResponseMessage answer, string message)
    {
        DirectoryInfo folder = Directory.CreateTempSubdirectory("openbao-download-");
        try
        {
            using var handler = new OneAnswer(answer);
            string cache = folder.CreateSubdirectory("cache").FullName;
            string target = folder.CreateSubdirectory("target").FullName;

            Func<Task> act = () => new OpenBaoDownload(handler, cache).UnpackAsync(target, TestContext.Current.CancellationToken);

            (await act.Should().ThrowAsync<InvalidOperationException>()).WithMessage(message);
            Directory.GetFiles(folder.FullName, "*", SearchOption.AllDirectories).Should().BeEmpty();
        }
        finally
        {
            await TemporaryFolder.DeleteAsync(folder);
        }
    }

    /// <summary>Stands in for GitHub, and gives the same answer to every request.</summary>
    private sealed class OneAnswer(HttpResponseMessage answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answer);
    }
}
