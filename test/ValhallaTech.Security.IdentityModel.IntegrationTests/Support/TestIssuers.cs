using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Stands in for the web sites of the token issuers. Each issuer that published a key has a metadata document and a key
/// set. Every other address answers 404.
/// </summary>
internal sealed class TestIssuers : HttpMessageHandler
{
    private const string MetadataPath = "/.well-known/openid-configuration";
    private const string KeySetPath = "/keys";

    private readonly ConcurrentDictionary<string, JsonArray> _keySets = new();
    private readonly ConcurrentQueue<Uri> _requests = new();

    /// <summary>The address of every request so far.</summary>
    public IReadOnlyCollection<Uri> Requests => _requests;

    /// <summary>Adds an entry to an issuer's key set. Call it before the issuer is asked for its keys.</summary>
    public void Publish(string issuer, JsonNode jwk) => _keySets.GetOrAdd(issuer, _ => []).Add(jwk.DeepClone());

    /// <inheritdoc/>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Uri address = request.RequestUri!; // HttpClient never sends a request without one.
        _requests.Enqueue(address);

        return Task.FromResult(Answer(address.AbsoluteUri) is { } json
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(json), RequestMessage = request }
            : new HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request });
    }

    private JsonObject? Answer(string address) => _keySets
        .Where(entry => address.StartsWith($"{entry.Key}/", StringComparison.Ordinal))
        .Select(entry => address[entry.Key.Length..] switch
        {
            MetadataPath => new JsonObject { ["issuer"] = entry.Key, ["jwks_uri"] = entry.Key + KeySetPath },
            KeySetPath => new JsonObject { ["keys"] = entry.Value.DeepClone() },
            _ => null,
        })
        .SingleOrDefault();
}
