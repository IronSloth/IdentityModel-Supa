using System;
using System.Buffers.Text;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Stands in for an OpenBao server with one <c>ES384</c> key, and answers at once. It gives the same signature each time. So
/// the time is that of the library's own work, without a network and without a server.
/// </summary>
internal sealed class StandInOpenBao : HttpMessageHandler
{
    private readonly byte[] _key;
    private readonly byte[] _signature;

    /// <summary>Makes the key and the signature.</summary>
    internal StandInOpenBao()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        string signature = Base64Url.EncodeToString(key.SignData([0], HashAlgorithmName.SHA384));
        _key = Answer(new JsonObject
        {
            ["type"] = "ecdsa-p384",
            ["latest_version"] = 1,
            ["keys"] = new JsonObject { ["1"] = new JsonObject { ["public_key"] = key.ExportSubjectPublicKeyInfoPem() } },
        });
        _signature = Answer(new JsonObject { ["key_version"] = 1, ["signature"] = $"vault:v1:{signature}" });
    }

    /// <summary>Makes a signing key that uses this server.</summary>
    internal OpenBaoSigningKey NewSigningKey() => new(new OpenBaoOptions
    {
        Address = new Uri("https://openbao.test:8200"),
        KeyName = "speed",
        GetToken = _ => ValueTask.FromResult("stand-in"),
        BackchannelHttpHandler = this,
    });

    /// <inheritdoc/>
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new ByteArrayContent(request.Method == HttpMethod.Get ? _key : _signature),
        });

    private static byte[] Answer(JsonObject data) =>
        Encoding.UTF8.GetBytes(new JsonObject { ["data"] = data }.ToJsonString());
}
