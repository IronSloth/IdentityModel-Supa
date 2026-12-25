using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.DPoP;

/// <summary>A proof is compared with the address that the caller sent. These tests use a real Kestrel server.</summary>
public class SentAddressTests
{
    private const string Origin = "http://api.test";

    /// <summary>Percent-encoding stays as it was sent, so the caller's proof matches.</summary>
    /// <param name="path">The path in the request and in the proof.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof for the path that was sent")]
    [InlineData("/users/7")]
    [InlineData("/users/a@b")]
    [InlineData("/users/a%40b")]
    [InlineData("/users/a%3Ab")]
    [InlineData("/users/a%2Bb")]
    [InlineData("/users/a%2Cb")]
    [InlineData("/users/a%26b")]
    [InlineData("/users/a%3Db")]
    [InlineData("/users/a%2Fb")]
    [InlineData("/users/a%20b")]
    [InlineData("/users/a%2541")]
    [InlineData("/users/caf%C3%A9")]
    public async Task Should_AcceptTheProof_When_ItNamesTheSentPath(string path)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);

        await api.ShouldAnswerAsync(new DPoPCaller(scenario), $"{path}?q=1", Origin + path, isAccepted: true);
    }

    /// <summary>Two paths that differ in their encoding are two addresses, unless RFC 3986 says that they are the same.</summary>
    /// <param name="sent">The path in the request.</param>
    /// <param name="named">The path in the proof.</param>
    [Theory(DisplayName = "DPoP on Kestrel: refuses a proof for another path")]
    [InlineData("/users/a%2541", "/users/aA")]
    [InlineData("/users/a%2541", "/users/a%41")]
    [InlineData("/users/a%2520b", "/users/a%20b")]
    [InlineData("/users/a%252Fb", "/users/a%2Fb")]
    [InlineData("/users/a%2Fb", "/users/a/b")]
    [InlineData("/users/a%40b", "/users/a@b")]
    [InlineData("/users/a\\b", "/users/a/b")]
    public async Task Should_RefuseTheProof_When_ItNamesAnotherPath(string sent, string named)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, named, Origin + named, isAccepted: true);

        await api.ShouldAnswerAsync(caller, sent, Origin + named, isAccepted: false);
    }

    /// <summary><c>UsePathBase</c> and <c>Map</c> move a part of the sent path, and the address stays the same.</summary>
    /// <param name="isMap">Whether the app uses <c>Map</c>. Otherwise it uses <c>UsePathBase</c>.</param>
    [Theory(DisplayName = "DPoP on Kestrel: accepts a proof for a path with a base that the app takes off")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_AcceptTheProof_When_TheAppTakesTheBaseOff(bool isMap)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario, app =>
        {
            if (isMap)
            {
                app.Map("/base", KestrelApi.AddSignIn);
            }
            else
            {
                app.UsePathBase("/base");
            }

            // The app's own call keeps WebApplication from running authentication in front of the base.
            KestrelApi.AddSignIn(app);
        });
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, "/base/users/a%40b", $"{Origin}/base/users/a%40b", isAccepted: true);
        await api.ShouldAnswerAsync(caller, "/base/users/a%40b", $"{Origin}/users/a%40b", isAccepted: false);
        await api.ShouldAnswerAsync(caller, "/base/users/a%40b", $"{Origin}/base/base/users/a%40b", isAccepted: false);
    }

    /// <summary>The caller sent the prefix, the proxy took it off, and the address has it again.</summary>
    [Fact(DisplayName = "DPoP on Kestrel: accepts a proof with the prefix that a proxy took off")]
    public async Task Should_AcceptTheProof_When_AProxyTookThePrefixOff()
    {
        const string Header = "X-Forwarded-Prefix: /proxy";
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario, app =>
        {
            app.UseForwardedHeaders(new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedPrefix });
            app.UsePathBase("/base");
            KestrelApi.AddSignIn(app);
        });
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, "/a%40b", $"{Origin}/proxy/a%40b", isAccepted: true, header: Header);
        await api.ShouldAnswerAsync(caller, "/base/a%40b", $"{Origin}/proxy/base/a%40b", isAccepted: true, header: Header);
        await api.ShouldAnswerAsync(caller, "/a%40b", $"{Origin}/a%40b", isAccepted: false, header: Header);
    }

    /// <summary>A target can be a whole address. The server checks that its host is the one in the <c>Host</c> header.</summary>
    [Fact(DisplayName = "DPoP on Kestrel: accepts a proof for a target that is a whole address")]
    public async Task Should_AcceptTheProof_When_TheTargetIsAWholeAddress()
    {
        const string Address = $"{Origin}/users/a%40b";
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, $"{Address}?q=1", Address, isAccepted: true);
        await api.ShouldAnswerAsync(caller, $"{Origin}/users/a%2541", $"{Origin}/users/aA", isAccepted: false);
    }

    /// <summary>The target <c>*</c> stands for the whole server, so no proof can name it.</summary>
    /// <param name="address">The address in the proof.</param>
    [Theory(DisplayName = "DPoP on Kestrel: refuses every proof for the target *")]
    [InlineData(Origin)]
    [InlineData($"{Origin}/*")]
    public async Task Should_RefuseTheProof_When_TheTargetIsTheWholeServer(string address)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, "/", address, isAccepted: address == Origin, method: "OPTIONS");

        await api.ShouldAnswerAsync(caller, "*", address, isAccepted: false, method: "OPTIONS");
    }

    /// <summary>The answer to a host that is no name is the normal refusal.</summary>
    /// <param name="host">The <c>Host</c> header.</param>
    [Theory(DisplayName = "DPoP on Kestrel: refuses a proof when the host is no name")]
    [InlineData("")]
    [InlineData("xn--")]
    [InlineData("xn--:80")]
    [InlineData("XN--")]
    public async Task Should_RefuseTheProof_When_TheHostIsNoName(string host)
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await KestrelApi.StartAsync(scenario);
        var caller = new DPoPCaller(scenario);
        await api.ShouldAnswerAsync(caller, "/me", $"{Origin}/me", isAccepted: true);

        await api.ShouldAnswerAsync(caller, "/me", $"{Origin}/me", isAccepted: false, host: host);
    }

    /// <summary>
    /// The proxy takes HTTPS and calls the API over HTTP. In the order that the one step's comment gives, the address has the
    /// scheme that the caller used.
    /// </summary>
    [Fact(DisplayName = "DPoP on Kestrel: accepts a proof for https behind a proxy when forwarded headers come first")]
    public async Task Should_AcceptTheProof_When_ForwardedHeadersRunBeforeAuthentication()
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await StartBehindProxyAsync(
            scenario,
            app => app.UseAuthentication().UseAuthorization());
        var caller = new DPoPCaller(scenario);

        await api.ShouldAnswerAsync(caller, "/me", DPoPCaller.Address, isAccepted: true, header: "X-Forwarded-Proto: https");
        await api.ShouldAnswerAsync(caller, "/me", DPoPCaller.Address, isAccepted: false);
    }

    /// <summary>Without the app's own calls, <c>WebApplication</c> puts authentication first, as the comment says.</summary>
    [Fact(DisplayName = "DPoP on Kestrel: refuses a proof for https when only UseForwardedHeaders is called")]
    public async Task Should_RefuseTheProof_When_AuthenticationRunsFirst()
    {
        await using var scenario = new TokenScenario();
        await using KestrelApi api = await StartBehindProxyAsync(scenario, addSignIn: null);

        await api.ShouldAnswerAsync(
            new DPoPCaller(scenario),
            "/me",
            DPoPCaller.Address,
            isAccepted: false,
            header: "X-Forwarded-Proto: https");
    }

    private static Task<KestrelApi> StartBehindProxyAsync(TokenScenario scenario, Action<WebApplication>? addSignIn) =>
        KestrelApi.StartAsync(scenario, app =>
        {
            app.UseForwardedHeaders(new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedProto });
            addSignIn?.Invoke(app);
            app.MapGet("/me", KestrelApi.AnswerAsync).RequireAuthorization();
        });
}
