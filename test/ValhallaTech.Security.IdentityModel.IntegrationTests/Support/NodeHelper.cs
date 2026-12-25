using System;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

[assembly: AssemblyFixture(typeof(NodeHelper))]

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Talks to <c>test/interop/interop.mjs</c>, which describes the requests. All tests share one process, which starts with
/// the first request. Requests wait for their turn.
/// </summary>
public sealed class NodeHelper : IDisposable
{
    private static readonly TimeSpan s_longestAnswer = TimeSpan.FromSeconds(60);
    private static readonly UTF8Encoding s_utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private readonly SemaphoreSlim _turn = new(1, 1);
    private Process? _process;

    /// <summary>The full path of <c>test/interop</c>.</summary>
    private static string Folder { get; } = typeof(NodeHelper).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "InteropDirectory")
        .Value!; // The project file always sets it.

    /// <summary>Starts Node in <c>test/interop</c>, with UTF-8 on its input and output.</summary>
    /// <param name="arguments">The script and its arguments.</param>
    /// <returns>The running process.</returns>
    public static Process StartNode(params string[] arguments) =>
        Process.Start(new ProcessStartInfo("node", arguments)
        {
            WorkingDirectory = Folder,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            StandardInputEncoding = s_utf8,
            StandardOutputEncoding = s_utf8,
        }) ?? throw new InvalidOperationException("Node did not start.");

    /// <summary>Sends one request.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the wait for the answer.</param>
    /// <returns>The answer. Its <c>ok</c> says whether the request worked.</returns>
    public async Task<JsonElement> AskAsync(JsonObject request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        await _turn.WaitAsync(cancellationToken);
        try
        {
            _process ??= StartNode("interop.mjs");
            await _process.StandardInput.WriteAsync($"{request.ToJsonString()}\n".AsMemory(), cancellationToken);
            await _process.StandardInput.FlushAsync(cancellationToken);
            string answer = await _process.StandardOutput.ReadLineAsync(cancellationToken).AsTask()
                .WaitAsync(s_longestAnswer, cancellationToken)
                ?? throw new InvalidOperationException("The Node helper stopped without an answer.");

            return JsonElement.Parse(answer);
        }
        catch
        {
            // A late answer would reach the wrong request, so the next request gets a new process.
            Stop();
            throw;
        }
        finally
        {
            _turn.Release();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Stop();
        _turn.Dispose();
    }

    private void Stop()
    {
        _process?.Kill(entireProcessTree: true);
        _process?.Dispose();
        _process = null;
    }
}
