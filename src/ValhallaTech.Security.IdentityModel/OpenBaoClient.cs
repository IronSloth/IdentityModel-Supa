using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Mime;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.Unicode;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Sends the two requests that the library makes to OpenBao for one key: read the key, and sign. It asks the app for the
/// OpenBao token for each request and does not keep it. No error holds that token, or an inner error that could hold it.
/// </summary>
internal sealed class OpenBaoClient : IDisposable
{
    /// <summary>How long one request may take, with the app's function for the OpenBao token.</summary>
    internal static readonly TimeSpan s_timeLimit = TimeSpan.FromSeconds(10);

    private readonly HttpClient _client;
    private readonly Uri _keyAddress;
    private readonly Uri _signAddress;
    private readonly Func<CancellationToken, ValueTask<string>> _getToken;
    private readonly TimeProvider _clock;

    /// <summary>Checks the settings and copies them. It sends nothing.</summary>
    /// <param name="options">The settings.</param>
    /// <param name="clock">The app's clock, which measures <see cref="s_timeLimit"/>.</param>
    /// <exception cref="ArgumentException">A setting is missing or not allowed. The message names it.</exception>
    internal OpenBaoClient(OpenBaoOptions options, TimeProvider clock)
    {
        Uri server = CheckAddress(options.Address);
        KeyName = Required(options.KeyName, nameof(options.KeyName));
        string name = EscapePart(KeyName, nameof(options.KeyName));
        string mount = string.Join(
            '/',
            Required(options.MountPath, nameof(options.MountPath))
                .Split('/')
                .Select(part => EscapePart(part, nameof(options.MountPath))));
        string engine = $"{server.AbsoluteUri.TrimEnd('/')}/v1/{mount}";
        _keyAddress = new Uri($"{engine}/keys/{name}");
        _signAddress = new Uri($"{engine}/sign/{name}");
        _getToken = options.GetToken ?? throw new ArgumentException($"{nameof(options.GetToken)} is required.");
        _clock = clock;

        // A request over http must stay on this machine, so it never goes through a proxy.
        bool isProxyAllowed = server.Scheme == Uri.UriSchemeHttps;
        (bool followsRedirects, bool usesProxy) = ReadChoices(options.BackchannelHttpHandler);
        if (followsRedirects)
        {
            throw new ArgumentException(
                $"{nameof(options.BackchannelHttpHandler)} must not follow redirects. Set its AllowAutoRedirect to false.");
        }

        if (usesProxy && !isProxyAllowed)
        {
            throw new ArgumentException(
                $"{nameof(options.BackchannelHttpHandler)} must not use a proxy for an http address. Set its UseProxy to false.");
        }

        _client = new HttpClient(
            options.BackchannelHttpHandler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = isProxyAllowed },
            disposeHandler: options.BackchannelHttpHandler is null)
        {
            MaxResponseContentBufferSize = PublishedKeySet.MaxAnswerLength,
        };
    }

    /// <summary>The name of the key in OpenBao.</summary>
    internal string KeyName { get; }

    /// <inheritdoc/>
    public void Dispose() => _client.Dispose();

    /// <summary>Reads the public details of the key.</summary>
    /// <exception cref="InvalidOperationException">
    /// OpenBao gave no usable key. The message names OpenBao and the key.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    internal async Task<OpenBaoKeyDetails> ReadKeyAsync(CancellationToken ct)
    {
        (HttpStatusCode status, string answer) = await SendAsync(HttpMethod.Get, _keyAddress, body: null, ct)
            .ConfigureAwait(false);
        if (status is not HttpStatusCode.OK)
        {
            throw NewError($"OpenBao answered the request to read it with the status {(int)status}");
        }

        return OpenBaoAnswer.TryReadKey(answer, out OpenBaoKeyDetails? key, out string? error) ? key : throw NewError(error);
    }

    /// <summary>Asks for a signature with the latest version in <paramref name="key"/>.</summary>
    /// <param name="key">What the library knows about the key.</param>
    /// <param name="data">The data to sign. OpenBao makes the hash that the algorithm needs.</param>
    /// <param name="ct">Cancels the request.</param>
    /// <returns>
    /// The signature as a signed token holds it, or null when OpenBao refuses to sign, for example with a version that is
    /// too old by now.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// OpenBao gave no usable signature. The message names OpenBao and the key.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    internal async Task<byte[]?> SignAsync(OpenBaoKeyDetails key, byte[] data, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["input"] = Convert.ToBase64String(data),
            ["key_version"] = key.LatestVersion,
            ["marshaling_algorithm"] = "jws",
        };
        if (HashOf(key.Algorithm) is string hash)
        {
            body["hash_algorithm"] = hash;
        }

        (HttpStatusCode status, string answer) = await SendAsync(HttpMethod.Post, _signAddress, body, ct).ConfigureAwait(false);

        // OpenBao 2.7.4 gives 500 for a version that it does not sign with, and 400 for a key that is gone.
        if (status is HttpStatusCode.BadRequest or HttpStatusCode.InternalServerError)
        {
            return null;
        }

        if (status is not HttpStatusCode.OK)
        {
            throw NewError($"OpenBao answered the request to sign with the status {(int)status}");
        }

        return OpenBaoAnswer.TryReadSignature(answer, key.Algorithm, key.LatestVersion, out byte[]? signature, out string? error)
            ? signature
            : throw NewError(error);
    }

    /// <summary>
    /// Waits for a task until <paramref name="ct"/> is canceled. The task can still fail after that, when nobody waits
    /// anymore. Its error is looked at here, so .NET does not report it as an unobserved one.
    /// </summary>
    internal static Task<T> WaitForAsync<T>(Task<T> task, CancellationToken ct)
    {
        _ = task.ContinueWith(
            static failed => failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

        return task.WaitAsync(ct);
    }

    /// <summary>Makes the error for a key that cannot be used now.</summary>
    /// <param name="problem">What is wrong, without a period at the end.</param>
    internal InvalidOperationException NewError(string problem) =>
        new($"The key '{KeyName}' in OpenBao cannot be used: {problem}.");

    /// <summary>Gives OpenBao's name of the hash of an algorithm, or null for ML-DSA, which has no separate hash.</summary>
    private static string? HashOf(string algorithm) => algorithm switch
    {
        SigningAlgorithms.ES384 => "sha2-384",
        SigningAlgorithms.ES512 => "sha2-512",
        _ => null,
    };

    private static Uri CheckAddress(Uri? address)
    {
        const string Setting = nameof(OpenBaoOptions.Address);
        if (address is null)
        {
            throw new ArgumentException($"{Setting} is required.");
        }

        if (!address.IsAbsoluteUri
            || !(address.Scheme == Uri.UriSchemeHttps || (address.Scheme == Uri.UriSchemeHttp && address.IsLoopback)))
        {
            throw new ArgumentException($"{Setting} must be an https address, or an http address on the same machine.");
        }

        return address.UserInfo.Length + address.Query.Length + address.Fragment.Length == 0
            ? address
            : throw new ArgumentException($"{Setting} must not hold a user name, a query or a fragment.");
    }

    private static string Required(string? value, string setting) =>
        string.IsNullOrWhiteSpace(value) ? throw new ArgumentException($"{setting} is required.") : value;

    /// <summary>
    /// Escapes one part of a path. OpenBao decodes a path before it takes it apart, so a slash stays a slash when it is
    /// escaped, and no part may hold one.
    /// </summary>
    private static string EscapePart(string part, string setting) =>
        part is "" or "." or ".." || part.Contains('/') || !Utf16.IsValid(part)
            ? throw new ArgumentException($"{setting} holds an empty part, a part of dots, or a character that is not allowed.")
            : Uri.EscapeDataString(part);

    /// <summary>Reads two choices of a handler of .NET, also inside others. Any other handler gives false for both.</summary>
    private static (bool FollowsRedirects, bool UsesProxy) ReadChoices(HttpMessageHandler? handler) => handler switch
    {
        DelegatingHandler outer => ReadChoices(outer.InnerHandler),
        SocketsHttpHandler sockets => (sockets.AllowAutoRedirect, sockets.UseProxy),
        HttpClientHandler client => (client.AllowAutoRedirect, client.UseProxy),
        _ => (false, false),
    };

    /// <summary>
    /// Says what kind of error it was, and nothing from its text, which a handler or a function of the app can have written.
    /// </summary>
    private static string Describe(Exception error) =>
        error is HttpRequestException { HttpRequestError: not HttpRequestError.Unknown } failed
            ? failed.HttpRequestError.ToString()
            : error.GetType().Name;

    private async Task<(HttpStatusCode Status, string Text)> SendAsync(
        HttpMethod method,
        Uri address,
        JsonObject? body,
        CancellationToken ct)
    {
        using var timeout = new CancellationTokenSource(s_timeLimit, _clock);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
        string step = "the app's function for the OpenBao token";
        string problem;
        try
        {
            // The app's own code may not look at the cancellation, so nothing here waits for it longer than that.
            string? token = await WaitForAsync(_getToken(either.Token).AsTask(), either.Token).ConfigureAwait(false);
            step = "the request to OpenBao";
            if (string.IsNullOrWhiteSpace(token))
            {
                problem = "the app gave no OpenBao token";
            }
            else if (token.AsSpan().ContainsAnyExceptInRange('!', '~'))
            {
                problem = "the app's OpenBao token holds a space, a line break or another character that is not allowed in it";
            }
            else
            {
                using var request = new HttpRequestMessage(method, address);
                request.Headers.Add("X-Vault-Token", token);
                request.Content = body is null
                    ? null
                    : new StringContent(body.ToJsonString(), Encoding.UTF8, MediaTypeNames.Application.Json);
                using HttpResponseMessage answer = await WaitForAsync(_client.SendAsync(request, either.Token), either.Token)
                    .ConfigureAwait(false);

                // A handler of the app may follow redirects by itself. The request in the answer then has another address.
                if (answer.RequestMessage?.RequestUri == address)
                {
                    return (answer.StatusCode, await answer.Content.ReadAsStringAsync(either.Token).ConfigureAwait(false));
                }

                problem = "the answer to the request to OpenBao came from another address";
            }
        }
        catch (Exception e)
        {
            ct.ThrowIfCancellationRequested();
            problem = timeout.IsCancellationRequested
                ? $"{step} took longer than {s_timeLimit.TotalSeconds} seconds"
                : $"{step} failed ({Describe(e)})";
        }

        throw NewError(problem);
    }
}
