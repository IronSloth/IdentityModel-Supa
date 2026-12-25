using System;
using System.Collections.Generic;
using System.Net.Http;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests decision AD-11 for a handler of the app: a request over <c>http</c> stays on the same machine, so the handler must
/// not use a proxy.
/// </summary>
public class OpenBaoProxyTests
{
    /// <summary>The handlers of .NET that the library checks. Each takes its <c>UseProxy</c>, and follows no redirects.</summary>
    private static readonly Dictionary<string, Func<bool, HttpMessageHandler>> s_handlers = new()
    {
        ["a sockets handler"] = NewSocketsHandler,
        ["a client handler"] = NewClientHandler,
        ["a sockets handler inside another one"] = useProxy => new PassingHandler { InnerHandler = NewSocketsHandler(useProxy) },
        ["a client handler inside two others"] = useProxy =>
            new PassingHandler { InnerHandler = new PassingHandler { InnerHandler = NewClientHandler(useProxy) } },
    };

    /// <summary>One row for each handler.</summary>
    public static IEnumerable<TheoryDataRow<string>> Handlers => TestRows.Named(s_handlers.Keys);

    /// <summary>For an <c>http</c> address, the error names the setting and says what to change.</summary>
    [Theory(DisplayName = "OpenBao proxy: must be off for http in")]
    [MemberData(nameof(Handlers))]
    public void Should_SayWhatToSet_When_AHandlerForHttpUsesAProxy(string name)
    {
        Build(name, "http://127.0.0.1:8200", useProxy: false).Should().NotThrow();

        Build(name, "http://127.0.0.1:8200", useProxy: true).Should().Throw<ArgumentException>()
            .Which.Message.Should().Contain(nameof(OpenBaoOptions.BackchannelHttpHandler))
            .And.Contain($"{nameof(SocketsHttpHandler.UseProxy)} to false");
    }

    /// <summary>For an <c>https</c> address, the app decides about a proxy.</summary>
    [Theory(DisplayName = "OpenBao proxy: may be on or off for https in")]
    [MemberData(nameof(Handlers))]
    public void Should_TakeTheHandler_When_TheAddressIsHttps(string name)
    {
        Build(name, "https://127.0.0.1:8200", useProxy: true).Should().NotThrow();
        Build(name, "https://127.0.0.1:8200", useProxy: false).Should().NotThrow();
    }

    private static Action Build(string name, string address, bool useProxy) => () =>
    {
        using HttpMessageHandler handler = s_handlers[name](useProxy);
        new OpenBaoSigningKey(new OpenBaoOptions
        {
            Address = new Uri(address),
            KeyName = VersionedOpenBao.KeyName,
            GetToken = _ => throw new InvalidOperationException("No request is sent here."),
            BackchannelHttpHandler = handler,
        }).Dispose();
    };

    private static SocketsHttpHandler NewSocketsHandler(bool useProxy) =>
        new() { AllowAutoRedirect = false, UseProxy = useProxy };

    private static HttpClientHandler NewClientHandler(bool useProxy) =>
        new() { AllowAutoRedirect = false, UseProxy = useProxy };

    /// <summary>Passes every request on, as the handlers of an app do.</summary>
    private sealed class PassingHandler : DelegatingHandler;
}
