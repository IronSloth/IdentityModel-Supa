using System.Net;
using System.Net.Http;
using System.Net.Mime;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Answers for the test issuer, with its metadata document and a key set that holds the given keys.</summary>
/// <param name="keys">The entries of the key set.</param>
internal sealed class PublishedIssuer(params JsonNode?[] keys) : HttpMessageHandler
{
    private const string MetadataAddress = $"{TestToken.Issuer}/.well-known/openid-configuration";
    private const string KeySetAddress = $"{TestToken.Issuer}/keys";

    private readonly string _keySet = new JsonObject { ["keys"] = new JsonArray(keys) }.ToJsonString();
    private readonly string _metadata =
        new JsonObject { ["issuer"] = TestToken.Issuer, ["jwks_uri"] = KeySetAddress }.ToJsonString();

    /// <inheritdoc/>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string? body = request.RequestUri?.AbsoluteUri switch
        {
            MetadataAddress => _metadata,
            KeySetAddress => _keySet,
            _ => null,
        };

        var answer = new HttpResponseMessage(body is null ? HttpStatusCode.NotFound : HttpStatusCode.OK)
        {
            Content = new StringContent(body ?? string.Empty, Encoding.UTF8, MediaTypeNames.Application.Json),
            RequestMessage = request,
        };
        return Task.FromResult(answer);
    }
}
