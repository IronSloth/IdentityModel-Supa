using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests where <see cref="OpenBaoSigningKey"/> sends its requests, and through which handler.</summary>
public class OpenBaoAddressTests
{
    /// <summary>Settings that would send a request to another path or place, each with the setting that the error names.</summary>
    private static readonly Dictionary<string, (Action<OpenBaoOptions> Change, string Setting)> s_wrongSettings = new()
    {
        ["a key name with a slash"] = (options => options.KeyName = "orders/sha2-256", nameof(OpenBaoOptions.KeyName)),
        ["a key name of one dot"] = (options => options.KeyName = ".", nameof(OpenBaoOptions.KeyName)),
        ["a key name of two dots"] = (options => options.KeyName = "..", nameof(OpenBaoOptions.KeyName)),
        ["a key name with half of a surrogate pair"] =
            (options => options.KeyName = "orders\ud800", nameof(OpenBaoOptions.KeyName)),
        ["a mount path with a slash at the start"] =
            (options => options.MountPath = "/transit", nameof(OpenBaoOptions.MountPath)),
        ["a mount path with a slash at the end"] =
            (options => options.MountPath = "transit/", nameof(OpenBaoOptions.MountPath)),
        ["a mount path with two slashes together"] =
            (options => options.MountPath = "team//transit", nameof(OpenBaoOptions.MountPath)),
        ["a mount path with two dots in it"] =
            (options => options.MountPath = "team/../transit", nameof(OpenBaoOptions.MountPath)),
        ["a mount path with half of a surrogate pair"] =
            (options => options.MountPath = "transit\udc00", nameof(OpenBaoOptions.MountPath)),
        ["an address with a user name"] =
            (options => options.Address = new Uri("https://user@openbao.test"), nameof(OpenBaoOptions.Address)),
        ["an address with a query"] =
            (options => options.Address = new Uri("https://openbao.test/?a=b"), nameof(OpenBaoOptions.Address)),
        ["an address with a fragment"] =
            (options => options.Address = new Uri("https://openbao.test/#a"), nameof(OpenBaoOptions.Address)),
        ["a sockets handler that follows redirects"] =
            (options => options.BackchannelHttpHandler = new SocketsHttpHandler(), nameof(OpenBaoOptions.BackchannelHttpHandler)),
        ["a client handler that follows redirects"] =
            (options => options.BackchannelHttpHandler = new HttpClientHandler(), nameof(OpenBaoOptions.BackchannelHttpHandler)),
        ["a handler that follows redirects inside another one"] = (
            options => options.BackchannelHttpHandler = new PassingHandler { InnerHandler = new SocketsHttpHandler() },
            nameof(OpenBaoOptions.BackchannelHttpHandler)),
    };

    /// <summary>One row for each wrong setting.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongSettings => TestRows.Named(s_wrongSettings.Keys);

    /// <summary>A setting that would change where a request goes is an error that names it.</summary>
    [Theory(DisplayName = "OpenBao address: refuses")]
    [MemberData(nameof(WrongSettings))]
    public void Should_NameTheSetting_When_ItWouldChangeWhereRequestsGo(string name)
    {
        (Action<OpenBaoOptions> change, string setting) = s_wrongSettings[name];
        using var openBao = new VersionedOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        new OpenBaoSigningKey(options).Dispose();

        change(options);
        Action act = () => new OpenBaoSigningKey(options).Dispose();

        act.Should().Throw<ArgumentException>().Which.Message.Should().Contain(setting);
    }

    /// <summary>A handler of .NET that does not follow redirects is taken, also inside another one.</summary>
    [Fact(DisplayName = "OpenBao address: takes a handler that does not follow redirects")]
    public void Should_TakeTheHandler_When_ItDoesNotFollowRedirects()
    {
        using var openBao = new VersionedOpenBao();
        using var sockets = new SocketsHttpHandler { AllowAutoRedirect = false };
        using var client = new HttpClientHandler { AllowAutoRedirect = false };
        using var outer = new PassingHandler { InnerHandler = sockets };
        HttpMessageHandler[] handlers = [sockets, client, outer];

        handlers.Should().AllSatisfy(handler =>
        {
            OpenBaoOptions options = openBao.NewOptions();
            options.BackchannelHttpHandler = handler;
            Action act = () => new OpenBaoSigningKey(options).Dispose();
            act.Should().NotThrow();
        });
    }

    /// <summary>Letters that mean something in an address are escaped, and a path in front of OpenBao is kept.</summary>
    [Fact(DisplayName = "OpenBao address: escapes the names and keeps the path of the server")]
    public async Task Should_EscapeTheNames_When_TheyHoldLettersOfAnAddress()
    {
        using var openBao = new VersionedOpenBao();
        OpenBaoOptions options = openBao.NewOptions();
        options.Address = new Uri("https://gateway.test/openbao/");
        options.MountPath = "team a/signing?";
        options.KeyName = "or ders#%2F..é";
        using var key = new OpenBaoSigningKey(options);

        await MakeTokenAsync(key);

        const string Engine = "https://gateway.test/openbao/v1/team%20a/signing%3F";
        openBao.Requests.Select(request => request.Address.AbsoluteUri).Should().Equal(
            $"{Engine}/keys/or%20ders%23%252F..%C3%A9",
            $"{Engine}/sign/or%20ders%23%252F..%C3%A9");
    }

    /// <summary>The app's own handler stays the app's to dispose.</summary>
    [Fact(DisplayName = "OpenBao address: does not dispose the app's handler")]
    public async Task Should_LeaveTheHandlerUsable_When_TheKeyIsDisposed()
    {
        using var openBao = new VersionedOpenBao();
        var key = new OpenBaoSigningKey(openBao.NewOptions());
        await MakeTokenAsync(key);

        key.Dispose();

        openBao.IsDisposed.Should().BeFalse();
        Func<Task> act = () => MakeTokenAsync(key);
        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    /// <summary>
    /// The library's own handler asks the proxy of the process only for an <c>https</c> address. It closes its connection
    /// when the key is disposed.
    /// </summary>
    [Fact(DisplayName = "OpenBao address: sends http straight to this machine and closes the connection at the end")]
    public async Task Should_UseNoProxy_When_TheAddressIsHttp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        IWebProxy before = HttpClient.DefaultProxy;
        var proxy = new RecordingProxy(before);
        HttpClient.DefaultProxy = proxy;
        try
        {
            Uri http = new($"http://{server.LocalEndpoint}");
            Uri https = new($"https://{server.LocalEndpoint}");
            using OpenBaoSigningKey key = NewKey(http);
            Task export = key.ExportPublicJwkAsync(ct).AsTask();
            using TcpClient connection = await server.AcceptTcpClientAsync(ct);
            await AnswerNotFoundAsync(connection.GetStream(), ct);
            Func<Task> act = () => export;
            await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*404*");

            key.Dispose();

            int read = await connection.GetStream().ReadAsync(new byte[1], ct).AsTask().WaitAsync(TimeSpan.FromSeconds(20), ct);
            read.Should().Be(0, "the connection is closed");

            using OpenBaoSigningKey other = NewKey(https);
            Task otherExport = other.ExportPublicJwkAsync(ct).AsTask();
            (await server.AcceptTcpClientAsync(ct)).Dispose();
            Func<Task> otherAct = () => otherExport;
            await otherAct.Should().ThrowAsync<InvalidOperationException>();
            proxy.Asked.Where(address => address.Authority == http.Authority).Select(address => address.Scheme)
                .Should().NotBeEmpty().And.OnlyContain(scheme => scheme == Uri.UriSchemeHttps);
        }
        finally
        {
            HttpClient.DefaultProxy = before;
        }

        static OpenBaoSigningKey NewKey(Uri address) => new(new OpenBaoOptions
        {
            Address = address,
            KeyName = VersionedOpenBao.KeyName,
            GetToken = _ => ValueTask.FromResult(VersionedOpenBao.Credential),
        });
    }

    /// <summary>Reads a request up to the empty line at its end, and answers it. The connection stays open.</summary>
    private static async Task AnswerNotFoundAsync(NetworkStream stream, CancellationToken ct)
    {
        var request = new StringBuilder();
        byte[] buffer = new byte[4096];
        while (!request.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            int read = await stream.ReadAsync(buffer, ct);
            read.Should().BePositive("the request must come to its end");
            request.Append(Encoding.ASCII.GetString(buffer, 0, read));
        }

        await stream.WriteAsync("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), ct);
    }

    private static Task<string> MakeTokenAsync(OpenBaoSigningKey key) =>
        new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key }).CreateSignedAsync(
            new TokenDescription { Audience = TestToken.Audience },
            TestContext.Current.CancellationToken);

    /// <summary>Passes every request on, as the handlers of an app do.</summary>
    private sealed class PassingHandler : DelegatingHandler;

    /// <summary>Notes the addresses that it is asked for, and answers as the proxy before it does.</summary>
    private sealed class RecordingProxy(IWebProxy before) : IWebProxy
    {
        /// <inheritdoc/>
        public ICredentials? Credentials { get; set; }

        /// <summary>The addresses so far.</summary>
        internal ConcurrentQueue<Uri> Asked { get; } = new();

        /// <inheritdoc/>
        public Uri? GetProxy(Uri destination)
        {
            Asked.Enqueue(destination);
            return destination.IsLoopback ? null : before.GetProxy(destination);
        }

        /// <inheritdoc/>
        public bool IsBypassed(Uri host)
        {
            Asked.Enqueue(host);
            return host.IsLoopback || before.IsBypassed(host);
        }
    }
}
