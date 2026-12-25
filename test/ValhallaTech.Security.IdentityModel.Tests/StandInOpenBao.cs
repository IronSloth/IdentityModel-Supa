using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Stands in for an OpenBao server with one key of one version. Its signatures have the right form and length, but no real
/// key made them. The integration tests use the real program.
/// </summary>
/// <param name="algorithm">The house algorithm of the key.</param>
internal sealed class StandInOpenBao(string algorithm = SigningAlgorithms.ES384) : HttpMessageHandler
{
    /// <summary>The name of the key.</summary>
    internal const string KeyName = "orders";

    /// <summary>The OpenBao token of the app.</summary>
    internal const string Credential = "s.TheCredentialOfTheApp";

    private readonly string _publicKey = OpenBaoAnswers.NewPublicKey(algorithm);
    private readonly List<(HttpMethod Method, Uri Address)> _requests = [];

    /// <summary>The address of every request so far.</summary>
    internal IEnumerable<Uri> Addresses => _requests.Select(request => request.Address);

    /// <summary>How often the key was read.</summary>
    internal int Reads => _requests.Count(request => request.Method == HttpMethod.Get);

    /// <summary>How often a signature was asked for.</summary>
    internal int Signs => _requests.Count(request => request.Method != HttpMethod.Get);

    /// <summary>The signature that it gives, or null for one of the right form with random bytes.</summary>
    internal string? SignatureText { get; set; }

    /// <summary>What happens to each request to sign, before the answer. Null means nothing.</summary>
    internal Func<CancellationToken, Task<HttpStatusCode>>? OnSign { get; set; }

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
        _requests.Add((request.Method, address));
        if (request.Method == HttpMethod.Get && address.AbsolutePath == $"/v1/transit/keys/{KeyName}")
        {
            return Json(request, OpenBaoAnswers.Key(OpenBaoAnswers.s_kinds[algorithm].Type, 1, (1, _publicKey)));
        }

        if (request.Method == HttpMethod.Get
            || !address.AbsolutePath.StartsWith($"/v1/transit/sign/{KeyName}", StringComparison.Ordinal))
        {
            return Error(request, HttpStatusCode.NotFound, []);
        }

        HttpStatusCode status = OnSign is null ? HttpStatusCode.OK : await OnSign(cancellationToken);
        if (status is not HttpStatusCode.OK)
        {
            // This is what the real program says when it does not sign with an old version anymore.
            return Error(
                request,
                status,
                ["1 error occurred:\n\t* requested version for signing is less than the minimum encryption key version\n\n"]);
        }

        byte[] signature = RandomNumberGenerator.GetBytes(OpenBaoAnswers.s_kinds[algorithm].SignatureLength);
        return Json(request, OpenBaoAnswers.Signature(SignatureText ?? OpenBaoAnswers.SignatureText(1, signature)));
    }

    private static HttpResponseMessage Json(HttpRequestMessage request, JsonObject answer) =>
        new(HttpStatusCode.OK) { Content = JsonContent.Create(answer), RequestMessage = request };

    private static HttpResponseMessage Error(HttpRequestMessage request, HttpStatusCode status, JsonArray errors) =>
        new(status) { Content = JsonContent.Create(new JsonObject { ["errors"] = errors }), RequestMessage = request };
}
