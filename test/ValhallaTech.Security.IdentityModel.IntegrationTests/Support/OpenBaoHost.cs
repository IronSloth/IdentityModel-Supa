using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

[assembly: AssemblyFixture(typeof(OpenBaoHost))]

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Gives tests an OpenBao server. The first test that asks for one gets the program, so a failed download fails exactly
/// the tests that need it. All of them use one copy of the program, which is deleted at the end.
/// </summary>
public sealed class OpenBaoHost : IAsyncDisposable
{
    private readonly Lazy<Task<string>> _program;
    private readonly Lazy<Task<OpenBaoServer>> _shared;
    private DirectoryInfo? _folder;

    /// <summary>Prepares the fixture. Nothing is downloaded or started yet.</summary>
    public OpenBaoHost()
    {
        // The result belongs to all tests, so the end of one test must not cancel it. Both have a time limit of their own.
        _program = new(() => UnpackAsync(CancellationToken.None));
        _shared = new(async () => await OpenBaoServer.StartNewAsync(await _program.Value, CancellationToken.None));
    }

    /// <summary>
    /// The server that tests share. A test makes its own keys there, and never stops it or changes another test's key.
    /// </summary>
    internal Task<OpenBaoServer> GetSharedServerAsync() => _shared.Value;

    /// <summary>Starts a server for one test, which disposes it.</summary>
    internal async Task<OpenBaoServer> StartServerAsync(CancellationToken cancellationToken) =>
        await OpenBaoServer.StartNewAsync(await GetProgramAsync(), cancellationToken);

    /// <summary>The full path of OpenBao's program.</summary>
    internal Task<string> GetProgramAsync() => _program.Value;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        try
        {
            // A server that did not start has cleaned up already, and the tests have reported it.
            if (_shared.IsValueCreated && await Task.WhenAny(_shared.Value) is { IsCompletedSuccessfully: true })
            {
                await (await _shared.Value).DisposeAsync();
            }
        }
        finally
        {
            if (_folder is not null)
            {
                await TemporaryFolder.DeleteAsync(_folder);
            }
        }
    }

    private async Task<string> UnpackAsync(CancellationToken cancellationToken)
    {
        using var handler = new SocketsHttpHandler();
        _folder = Directory.CreateTempSubdirectory("openbao-program-");

        return await new OpenBaoDownload(handler, OpenBaoDownload.DefaultCacheFolder)
            .UnpackAsync(_folder.FullName, cancellationToken);
    }
}
