using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>How the web site of a <see cref="ChangingIssuer"/> answers.</summary>
internal enum IssuerState
{
    /// <summary>It sends its documents.</summary>
    Works,

    /// <summary>It refuses the connection.</summary>
    RefusesConnection,

    /// <summary>It answers with status 503.</summary>
    SendsStatus503,

    /// <summary>It starts an answer with status 200 and never completes it.</summary>
    NeverCompletes,

    /// <summary>It answers with status 200 and the body <c>not json</c>.</summary>
    SendsNoJson,
}

/// <summary>
/// The web site of the test issuer, whose key set and state change while the app runs. It counts the reads of its key set.
/// </summary>
internal sealed class ChangingIssuer : HttpMessageHandler
{
    private const string MetadataAddress = $"{TokenScenario.Issuer}/.well-known/openid-configuration";
    private const string KeySetAddress = $"{TokenScenario.Issuer}/keys";

    private readonly Lock _lock = new();
    private JsonArray _keys = [];
    private int _keySetReads;
    private int _waiting;
    private TaskCompletionSource _waits = NewSignal();

    /// <summary>How the issuer answers from now on.</summary>
    public IssuerState State { get; set; }

    /// <summary>Holds back every answer of an issuer that works until this completes. It is complete at first.</summary>
    public Task Gate { get; set; } = Task.CompletedTask;

    /// <summary>How often the key set was asked for.</summary>
    public int KeySetReads => Volatile.Read(ref _keySetReads);

    /// <summary>Completes as soon as a request waits for its answer. It is complete already while one waits.</summary>
    public Task RequestWaits
    {
        get
        {
            lock (_lock)
            {
                return _waits.Task;
            }
        }
    }

    /// <summary>Replaces the whole key set. Without keys, it becomes <c>{"keys":[]}</c>.</summary>
    public void Publish(params TestKey[] keys)
    {
        var entries = new JsonArray();
        foreach (TestKey key in keys)
        {
            entries.Add(key.PublicJwk());
        }

        lock (_lock)
        {
            _keys = entries;
        }
    }

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        string? address = request.RequestUri?.AbsoluteUri;
        if (address == KeySetAddress)
        {
            Interlocked.Increment(ref _keySetReads);
        }

        switch (State)
        {
            case IssuerState.RefusesConnection:
                throw new HttpRequestException(
                    HttpRequestError.ConnectionError,
                    "The connection was refused.",
                    new SocketException((int)SocketError.ConnectionRefused));
            case IssuerState.SendsStatus503:
                return Answer(request, HttpStatusCode.ServiceUnavailable, new StringContent(string.Empty));
            case IssuerState.NeverCompletes:
                return Answer(request, HttpStatusCode.OK, new EndlessContent(this));
            case IssuerState.SendsNoJson:
                return Answer(request, HttpStatusCode.OK, new StringContent("not json"));
            default:
                await WaitForAsync(Gate, cancellationToken);

                return FindDocument(address) is { } json
                    ? Answer(request, HttpStatusCode.OK, JsonContent.Create(json))
                    : Answer(request, HttpStatusCode.NotFound, new StringContent(string.Empty));
        }
    }

    private static HttpResponseMessage Answer(HttpRequestMessage request, HttpStatusCode status, HttpContent content) =>
        new(status) { Content = content, RequestMessage = request };

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private JsonObject? FindDocument(string? address)
    {
        lock (_lock)
        {
            return address switch
            {
                MetadataAddress => new JsonObject { ["issuer"] = TokenScenario.Issuer, ["jwks_uri"] = KeySetAddress },
                KeySetAddress => new JsonObject { ["keys"] = _keys.DeepClone() },
                _ => null,
            };
        }
    }

    /// <summary>
    /// Waits, and shows that in <see cref="RequestWaits"/>. A canceled request stops waiting before the cancellation
    /// returns. So after a test has moved the clock, a request that ran out of time no longer shows.
    /// </summary>
    private async Task WaitForAsync(Task end, CancellationToken cancellationToken)
    {
        if (end.IsCompleted)
        {
            return;
        }

        lock (_lock)
        {
            _waiting++;
            _waits.TrySetResult();
        }

        int isOver = 0;
        try
        {
            await using CancellationTokenRegistration registration = cancellationToken.Register(StopOnce);
            await end.WaitAsync(cancellationToken);
        }
        finally
        {
            StopOnce();
        }

        void StopOnce()
        {
            if (Interlocked.Exchange(ref isOver, 1) == 0)
            {
                StopWaiting();
            }
        }
    }

    private void StopWaiting()
    {
        lock (_lock)
        {
            _waiting--;
            if (_waiting == 0)
            {
                _waits = NewSignal();
            }
        }
    }

    /// <summary>A body that starts and never ends.</summary>
    /// <param name="issuer">The issuer that sends it.</param>
    private sealed class EndlessContent(ChangingIssuer issuer) : HttpContent
    {
        private static readonly Task s_never = new TaskCompletionSource().Task;

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context,
            CancellationToken cancellationToken)
        {
            await stream.WriteAsync("{"u8.ToArray(), cancellationToken);
            await issuer.WaitForAsync(s_never, cancellationToken);
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;

            return false;
        }
    }
}
