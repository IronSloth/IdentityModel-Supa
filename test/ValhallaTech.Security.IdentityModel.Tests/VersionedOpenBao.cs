using System;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>One request that <see cref="VersionedOpenBao"/> got.</summary>
/// <param name="Method">GET to read the key, and POST to sign.</param>
/// <param name="Address">The address, as the library wrote it.</param>
/// <param name="Credential">The OpenBao token in it.</param>
internal sealed record OpenBaoRequest(HttpMethod Method, Uri Address, string Credential);

/// <summary>
/// Stands in for an OpenBao server with one key of up to three versions. A test can rotate the key, and can change or hold back each
/// answer. Every byte of a signature is the number of the version that signed, so a test sees which one it was.
/// </summary>
internal sealed class VersionedOpenBao : HttpMessageHandler
{
    /// <summary>The name of the key.</summary>
    internal const string KeyName = "orders";

    /// <summary>The OpenBao token of the app.</summary>
    internal const string Credential = "s.TheOneCredential";

    private string[] _publicKeys = NewPublicKeys(SigningAlgorithms.ES384);
    private volatile string _algorithm = SigningAlgorithms.ES384;

    /// <summary>The latest version, from 1 to 3.</summary>
    internal int LatestVersion { get; set; } = 1;

    /// <summary>The first version that may sign. A request for an older one gets <see cref="Refusal"/>.</summary>
    internal int FirstSigningVersion { get; set; }

    /// <summary>The status of the answer to a request to sign with a version that is too old.</summary>
    internal HttpStatusCode Refusal { get; set; } = HttpStatusCode.InternalServerError;

    /// <summary>Whether something disposed this handler, which belongs to the test.</summary>
    internal bool IsDisposed { get; private set; }

    /// <summary>Every request so far.</summary>
    internal ConcurrentQueue<OpenBaoRequest> Requests { get; } = new();

    /// <summary>How often the key was read.</summary>
    internal int Reads => Requests.Count(request => request.Method == HttpMethod.Get);

    /// <summary>How often a signature was asked for.</summary>
    internal int Signs => Requests.Count(request => request.Method == HttpMethod.Post);

    /// <summary>Takes the request and the answer that is ready for it, and gives the answer to send. Null changes nothing.</summary>
    internal Func<HttpRequestMessage, HttpResponseMessage, CancellationToken, Task<HttpResponseMessage>>? OnAnswer { get; set; }

    /// <summary>Reads the <c>kid</c> of a token, and the version that signed it.</summary>
    internal static (string? KeyId, int Version) Read(string token)
    {
        string[] parts = token.Split('.');
        return ((string?)JsonNode.Parse(Base64Url.DecodeFromChars(parts[0]))?["kid"], Base64Url.DecodeFromChars(parts[2])[0]);
    }

    /// <summary>The key ID of a version, as the library must write it.</summary>
    internal string KeyIdOf(int version) =>
        OpenBaoAnswer.TryReadKey(KeyAnswer(_publicKeys.Length).ToJsonString(), out OpenBaoKeyDetails? key, out string? error)
            ? key.PublicKeys[version].Kid
            : throw new InvalidOperationException(error);

    /// <summary>Puts a new key of another kind in place of the key, with the same name.</summary>
    internal void ReplaceKey(string algorithm)
    {
        _publicKeys = NewPublicKeys(algorithm);
        _algorithm = algorithm;
    }

    /// <summary>The settings of an app that uses this server.</summary>
    internal OpenBaoOptions NewOptions() => new()
    {
        Address = new Uri("https://openbao.test:8200"),
        KeyName = KeyName,
        GetToken = _ => ValueTask.FromResult(Credential),
        BackchannelHttpHandler = this,
    };

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        Uri address = request.RequestUri!; // HttpClient never sends a request without one.
        Requests.Enqueue(new OpenBaoRequest(request.Method, address, request.Headers.GetValues("X-Vault-Token").Single()));
        HttpResponseMessage answer = request.Method == HttpMethod.Get
            ? Json(HttpStatusCode.OK, KeyAnswer(LatestVersion))
            : Sign(await request.Content!.ReadFromJsonAsync<JsonObject>(cancellationToken)); // Every POST has one.
        answer.RequestMessage = request;

        return OnAnswer is null ? answer : await OnAnswer(request, answer, cancellationToken);
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        IsDisposed = true;
        base.Dispose(disposing);
    }

    private static string[] NewPublicKeys(string algorithm) =>
        [.. Enumerable.Range(0, 3).Select(_ => OpenBaoAnswers.NewPublicKey(algorithm))];

    private static HttpResponseMessage Json(HttpStatusCode status, JsonObject answer) =>
        new(status) { Content = JsonContent.Create(answer) };

    private JsonObject KeyAnswer(int latestVersion)
    {
        IEnumerable<(int, string)> versions = _publicKeys.Take(latestVersion).Select((key, index) => (index + 1, key));
        return OpenBaoAnswers.Key(OpenBaoAnswers.s_kinds[_algorithm].Type, latestVersion, [.. versions]);
    }

    private HttpResponseMessage Sign(JsonObject? body)
    {
        int version = int.Parse(body!["key_version"]!.ToJsonString(), CultureInfo.InvariantCulture); // The library sends it.
        if (version < FirstSigningVersion)
        {
            return Json(Refusal, new JsonObject { ["errors"] = new JsonArray("This version does not sign.") });
        }

        byte[] signature = new byte[OpenBaoAnswers.s_kinds[_algorithm].SignatureLength];
        Array.Fill(signature, (byte)version);

        return Json(HttpStatusCode.OK, OpenBaoAnswers.Signature(OpenBaoAnswers.SignatureText(version, signature)));
    }
}
