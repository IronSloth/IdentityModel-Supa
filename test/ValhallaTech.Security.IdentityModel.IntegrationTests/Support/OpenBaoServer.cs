using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>One request that OpenBao wrote to its audit file.</summary>
/// <param name="IsFromTheTests">Whether the tests' own root token sent it, to set something up.</param>
/// <param name="Operation">What was asked, such as <c>read</c> or <c>update</c>.</param>
/// <param name="Path">The path, without <c>/v1/</c>.</param>
internal sealed record AuditedRequest(bool IsFromTheTests, string Operation, string Path);

/// <summary>
/// One OpenBao server with raft storage and an audit file, in a temporary folder and on a free port of this machine. It
/// has a transit secrets engine at <c>transit</c>. The members that change something use the root token. Disposing it
/// stops the process and deletes the folder.
/// </summary>
internal sealed class OpenBaoServer : IAsyncDisposable
{
    /// <summary>The path of the transit secrets engine that every server has.</summary>
    public const string DefaultMount = "transit";

    private const string AppPolicy = "app";
    private static readonly TimeSpan s_longestStart = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_pause = TimeSpan.FromMilliseconds(50);

    private readonly string _programPath;
    private readonly DirectoryInfo _folder;
    private readonly HttpClient _client;
    private readonly ConcurrentQueue<string> _output = new();
    private Process? _process;
    private string? _unsealKey;

    private OpenBaoServer(string programPath)
    {
        _programPath = programPath;
        _folder = Directory.CreateTempSubdirectory("openbao-server-");
        (int port, int clusterPort) = FindFreePorts();
        Address = new Uri($"http://127.0.0.1:{port}");
        ClusterAddress = new Uri($"http://127.0.0.1:{clusterPort}");
        _client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri(Address, "/v1/") };
    }

    /// <summary>The address that apps use. It stays the same when the server is started again.</summary>
    public Uri Address { get; }

    /// <summary>The version that the running server reports.</summary>
    public Version Version { get; private set; } = new();

    /// <summary>The ID of the server's process, or null while it is stopped.</summary>
    public int? ProcessId => _process?.Id;

    /// <summary>The folder that holds everything that the server writes.</summary>
    public string Folder => _folder.FullName;

    /// <summary>A credential that may do everything. The tests set keys up with it.</summary>
    public string RootToken { get; private set; } = string.Empty;

    private Uri ClusterAddress { get; }

    private string AuditPath => Path.Combine(Folder, "audit.log");

    /// <summary>Starts a new server and sets it up.</summary>
    /// <param name="programPath">The full path of OpenBao's program.</param>
    /// <param name="cancellationToken">Cancels the start.</param>
    /// <returns>The running server. The caller disposes it.</returns>
    /// <exception cref="InvalidOperationException">The server did not start. The message holds what it printed.</exception>
    public static async Task<OpenBaoServer> StartNewAsync(string programPath, CancellationToken cancellationToken)
    {
        var server = new OpenBaoServer(programPath);
        try
        {
            await server.StartAsync(cancellationToken);
            await server.MountTransitAsync(DefaultMount, cancellationToken);

            return server;
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
    }

    /// <summary>Starts the server, also again after <see cref="StopAsync"/>. It still has all its keys then.</summary>
    /// <param name="cancellationToken">Cancels the start.</param>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await File.WriteAllTextAsync(Path.Combine(Folder, "openbao.hcl"), Configuration(), cancellationToken);
        Directory.CreateDirectory(Path.Combine(Folder, "data"));
        _process = StartProcess();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(s_longestStart);
        try
        {
            JsonElement status = await WaitForAsync("sys/seal-status", timeout.Token);
            Version = Version.Parse(status.GetProperty("version").GetString()!); // OpenBao always reports it.
            if (_unsealKey is null)
            {
                await InitializeAsync(timeout.Token);
            }

            await SendAsync(HttpMethod.Put, "sys/unseal", new JsonObject { ["key"] = _unsealKey }, timeout.Token);
            await WaitForAsync("sys/health", timeout.Token);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw NewStartError($"It was not ready after {s_longestStart.TotalSeconds} seconds.", e);
        }
    }

    /// <summary>Stops the server's process. Its folder stays.</summary>
    public async Task StopAsync()
    {
        if (_process is null)
        {
            return;
        }

        _process.Kill(entireProcessTree: true);
        await _process.WaitForExitAsync(CancellationToken.None);
        _process.Dispose();
        _process = null;
    }

    /// <summary>Adds a transit secrets engine, and lets apps read keys and sign there.</summary>
    public async Task MountTransitAsync(string mount, CancellationToken cancellationToken)
    {
        await SendAsync(HttpMethod.Post, $"sys/mounts/{mount}", new JsonObject { ["type"] = "transit" }, cancellationToken);
        await SendAsync(
            HttpMethod.Post,
            $"sys/policies/acl/{AppPolicy}-{mount.Replace('/', '-')}",
            new JsonObject
            {
                ["policy"] = $$"""
                    path "{{mount}}/keys/+" { capabilities = ["read"] }
                    path "{{mount}}/sign/*" { capabilities = ["update"] }
                    """,
            },
            cancellationToken);
    }

    /// <summary>Makes a key.</summary>
    /// <param name="name">The name.</param>
    /// <param name="type">OpenBao's name for the kind, such as <c>ecdsa-p384</c>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <param name="mount">The path of the secrets engine.</param>
    /// <param name="isExportable">Whether OpenBao may give out the private part.</param>
    public Task CreateKeyAsync(
        string name,
        string type,
        CancellationToken cancellationToken,
        string mount = DefaultMount,
        bool isExportable = false) =>
        SendAsync(
            HttpMethod.Post,
            $"{mount}/keys/{name}",
            new JsonObject { ["type"] = type, ["exportable"] = isExportable },
            cancellationToken);

    /// <summary>Reads what OpenBao tells about a key.</summary>
    public async Task<JsonElement> ReadKeyAsync(string name, CancellationToken cancellationToken) =>
        (await SendAsync(HttpMethod.Get, $"{DefaultMount}/keys/{name}", null, cancellationToken)).GetProperty("data");

    /// <summary>Adds a new version to a key.</summary>
    public Task RotateKeyAsync(string name, CancellationToken cancellationToken) =>
        SendAsync(HttpMethod.Post, $"{DefaultMount}/keys/{name}/rotate", null, cancellationToken);

    /// <summary>Makes OpenBao refuse to sign with the versions before <paramref name="version"/>.</summary>
    public Task RefuseVersionsBeforeAsync(string name, int version, CancellationToken cancellationToken) =>
        SendAsync(
            HttpMethod.Post,
            $"{DefaultMount}/keys/{name}/config",
            new JsonObject { ["min_encryption_version"] = version },
            cancellationToken);

    /// <summary>Signs data without the library, in the form that a signed token holds.</summary>
    /// <param name="name">The key.</param>
    /// <param name="hash">OpenBao's name of the hash, or null for a key that needs none.</param>
    /// <param name="data">The data.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The signature as base64url text.</returns>
    public async Task<string> SignAsync(string name, string? hash, byte[] data, CancellationToken cancellationToken)
    {
        var request = new JsonObject { ["input"] = Convert.ToBase64String(data), ["marshaling_algorithm"] = "jws" };
        if (hash is not null)
        {
            request["hash_algorithm"] = hash;
        }

        JsonElement answer = await SendAsync(HttpMethod.Post, $"{DefaultMount}/sign/{name}", request, cancellationToken);

        return answer.GetProperty("data").GetProperty("signature").GetString()!.Split(':')[2]; // It is vault:v1:signature.
    }

    /// <summary>Makes a new credential for an app. It may only sign and read keys.</summary>
    public async Task<string> CreateAppTokenAsync(CancellationToken cancellationToken)
    {
        JsonElement policies = (await SendAsync(HttpMethod.Get, "sys/policies/acl?list=true", null, cancellationToken))
            .GetProperty("data").GetProperty("keys");
        var appPolicies = new JsonArray(
            [
                .. policies.EnumerateArray()
                    .Select(policy => policy.GetString())
                    .Where(policy => policy!.StartsWith(AppPolicy, StringComparison.Ordinal)) // A name is always text.
                    .Select(policy => JsonValue.Create(policy)),
            ]);
        JsonElement answer = await SendAsync(
            HttpMethod.Post,
            "auth/token/create",
            new JsonObject { ["policies"] = appPolicies, ["no_default_policy"] = true, ["display_name"] = "app" },
            cancellationToken);

        return answer.GetProperty("auth").GetProperty("client_token").GetString()!; // A good answer always has it.
    }

    /// <summary>
    /// Reads every request in the audit file so far, in order. OpenBao writes a request there before it answers.
    /// </summary>
    public async Task<IReadOnlyList<AuditedRequest>> ReadAuditAsync(CancellationToken cancellationToken)
    {
        await using var file = new FileStream(
            AuditPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(file, Encoding.UTF8);
        var requests = new List<AuditedRequest>();
        while (await reader.ReadLineAsync(cancellationToken) is { } line)
        {
            var entry = JsonElement.Parse(line);
            JsonElement request = entry.GetProperty("request");
            string path = request.GetProperty("path").GetString()!; // OpenBao writes it in every entry.

            // OpenBao itself writes one entry for sys/audit/test when it opens the file.
            if (entry.GetProperty("type").ValueEquals("request") && path != "sys/audit/test")
            {
                requests.Add(new AuditedRequest(IsRoot(entry), request.GetProperty("operation").GetString()!, path));
            }
        }

        return requests;
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _client.Dispose();
        await TemporaryFolder.DeleteAsync(_folder);
    }

    private static bool IsRoot(JsonElement entry) =>
        entry.TryGetProperty("auth", out JsonElement auth)
        && auth.TryGetProperty("policies", out JsonElement policies)
        && policies.EnumerateArray().Any(policy => policy.ValueEquals("root"));

    /// <summary>Finds two ports that nothing uses. Both are held until both are known, so they differ.</summary>
    private static (int Port, int ClusterPort) FindFreePorts()
    {
        using var first = new TcpListener(IPAddress.Loopback, 0);
        using var second = new TcpListener(IPAddress.Loopback, 0);
        first.Start();
        second.Start();

        return (((IPEndPoint)first.LocalEndpoint).Port, ((IPEndPoint)second.LocalEndpoint).Port);
    }

    /// <summary>
    /// Writes the server's settings. The shortest election time makes the only node ready in about 2 seconds.
    /// </summary>
    private string Configuration() => $$"""
        storage "raft" {
          path = {{Quote(Path.Combine(Folder, "data"))}}
          node_id = "only"
          performance_multiplier = 1
        }
        listener "tcp" {
          address = "{{Address.Authority}}"
          cluster_address = "{{ClusterAddress.Authority}}"
          tls_disable = true
        }
        api_addr = "{{Address.GetLeftPart(UriPartial.Authority)}}"
        cluster_addr = "{{ClusterAddress.GetLeftPart(UriPartial.Authority)}}"
        audit "file" "requests" {
          options {
            file_path = {{Quote(AuditPath)}}
          }
        }
        """;

    /// <summary>Writes a path as text of the settings file, where a backslash would need another one.</summary>
    private static string Quote(string path) => $"\"{path.Replace('\\', '/')}\"";

    private Process StartProcess()
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo(_programPath, ["server", $"-config={Path.Combine(Folder, "openbao.hcl")}"])
            {
                WorkingDirectory = Folder,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            },
        };
        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            process.StartInfo.KillOnParentExit = true; // A test host that is ended cannot stop the server itself.
        }

        process.OutputDataReceived += (_, line) => _output.Enqueue(line.Data ?? string.Empty);
        process.ErrorDataReceived += (_, line) => _output.Enqueue(line.Data ?? string.Empty);
        try
        {
            process.Start();
        }
        catch (Win32Exception e)
        {
            process.Dispose();
            throw NewStartError(e.Message, e);
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        return process;
    }

    private async Task InitializeAsync(CancellationToken cancellationToken)
    {
        JsonElement secrets = await SendAsync(
            HttpMethod.Put,
            "sys/init",
            new JsonObject { ["secret_shares"] = 1, ["secret_threshold"] = 1 },
            cancellationToken);
        _unsealKey = secrets.GetProperty("keys_base64")[0].GetString();
        RootToken = secrets.GetProperty("root_token").GetString()!; // A good answer always has it.
        _client.DefaultRequestHeaders.Add("X-Vault-Token", RootToken);
    }

    /// <summary>Asks again and again until the answer is 200.</summary>
    private async Task<JsonElement> WaitForAsync(string path, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (_process is { HasExited: true } stopped)
            {
                await stopped.WaitForExitAsync(cancellationToken); // This also waits for the last lines that it printed.
                throw NewStartError($"The process ended with exit code {stopped.ExitCode}.", null);
            }

            try
            {
                using HttpResponseMessage response = await _client.GetAsync(path, cancellationToken);
                if (response.StatusCode is HttpStatusCode.OK)
                {
                    return await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken);
                }
            }
            catch (HttpRequestException)
            {
                // The server does not listen yet.
            }

            await Task.Delay(s_pause, cancellationToken);
        }
    }

    private async Task<JsonElement> SendAsync(
        HttpMethod method,
        string path,
        JsonObject? body,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, path)
        {
            Content = body is null ? null : JsonContent.Create(body),
        };
        using HttpResponseMessage response = await _client.SendAsync(request, cancellationToken);
        string answer = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(
                $"The test's own request {method} {path} to OpenBao failed with {(int)response.StatusCode}: {answer}");
        }

        return answer.Length == 0 ? default : JsonElement.Parse(answer);
    }

    private InvalidOperationException NewStartError(string problem, Exception? cause) =>
        new($"OpenBao did not start. {problem} It printed:\n{string.Join('\n', _output)}", cause);
}
