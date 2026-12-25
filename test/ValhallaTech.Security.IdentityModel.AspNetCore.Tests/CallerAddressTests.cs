using System;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="CallerAddress"/>. Each row says what the server gives, and the address that comes out.</summary>
public class CallerAddressTests
{
    /// <summary>The path of the address is the one that was sent, with its percent-encoding and without the query.</summary>
    /// <param name="target">The target as it was sent.</param>
    /// <param name="path">The decoded path that the server gives.</param>
    /// <param name="expected">The path of the address.</param>
    [Theory(DisplayName = "CallerAddress: keeps the path as it was sent")]
    [InlineData("/", "/", "/")]
    [InlineData("/users/a%40b", "/users/a@b", "/users/a%40b")]
    [InlineData("/users/a%2541", "/users/a%41", "/users/a%2541")]
    [InlineData("/users/7?next=/a", "/users/7", "/users/7")]
    [InlineData("//users/7", "//users/7", "//users/7")]
    [InlineData("/a?b=http://c.test/d", "/a", "/a")]
    [InlineData("/old", "/new", "/old")]
    [InlineData("http://api.test/users/a%40b?q=/x", "/users/a@b", "/users/a%40b")]
    [InlineData("HTTPS://api.test:8443/users/7", "/users/7", "/users/7")]
    [InlineData("http://api.test", "/", "/")]
    [InlineData("http://api.test?q=/x", "/", "/")]
    public void Should_KeepTheSentPath_When_TheServerGivesTheTarget(string target, string path, string expected) =>
        Read(target, pathBase: null, path).Should().Be($"https://api.test{expected}");

    /// <summary>The sent path has the base in it already, or a proxy took all of the base or its first part off.</summary>
    /// <param name="target">The target as it was sent.</param>
    /// <param name="pathBase">The base that the app has set.</param>
    /// <param name="path">The rest of the decoded path.</param>
    /// <param name="expected">The path of the address.</param>
    [Theory(DisplayName = "CallerAddress: adds the part of the base that was not sent")]
    [InlineData("/base/users/a%40b", "/base", "/users/a@b", "/base/users/a%40b")]
    [InlineData("/base", "/base", "", "/base")]
    [InlineData("/users/a%40b", "/base", "/users/a@b", "/base/users/a%40b")]
    [InlineData("/users/7", "/base/", "/users/7", "/base/users/7")]
    [InlineData("/base/7", "/base", "/base/7", "/base/base/7")]
    [InlineData("/api/7", "/proxy/api", "/7", "/proxy/api/7")]
    [InlineData("/users/7", "/caf\u00e9", "/users/7", "/caf%C3%A9/users/7")]
    [InlineData("http://api.test/users/7", "/base", "/users/7", "/base/users/7")]
    public void Should_HaveTheBaseOnce_When_TheAppHasABase(string target, string pathBase, string path, string expected) =>
        Read(target, pathBase, path).Should().Be($"https://api.test{expected}");

    /// <summary>Such a target gives no address, and does not throw.</summary>
    /// <param name="target">The target as it was sent.</param>
    /// <param name="pathBase">The base that the app has set.</param>
    /// <param name="path">The rest of the decoded path.</param>
    [Theory(DisplayName = "CallerAddress: gives nothing for a target without a usable path")]
    [InlineData("*", "", "")]
    [InlineData("api.test:443", "", "")]
    [InlineData("users/7", "", "/users/7")]
    [InlineData("ftp://api.test/users/7", "", "/users/7")]
    [InlineData("?q=/users/7", "", "/users/7")]
    [InlineData("/users\\7", "", "/users\\7")]
    [InlineData("/users#7", "", "/users#7")]
    [InlineData("/users/7\t", "", "/users/7\t")]
    [InlineData("/caf\u00e9", "", "/caf\u00e9")]
    [InlineData("/users/%00", "/base", "/users/7")]
    [InlineData("/old", "/base", "/new")]
    [InlineData("/7", "/base", "/users/7")]
    [InlineData("/base/users/7", "/base", "/7")]
    [InlineData("/users/7", "/a%41", "/users/7")]
    [InlineData("http://api.test/users/7%20", "", "/users/7")]
    [InlineData("http://api.test/users/7", "", "/v1/users/7")]
    [InlineData("http://api.test/users/7", "", "")]
    public void Should_GiveNothing_When_TheTargetHasNoUsablePath(string target, string pathBase, string path) =>
        Read(target, pathBase, path).Should().BeNull();

    /// <summary>
    /// A server can leave the target out. A decoded path then gives the address, unless it has a percent sign or is empty.
    /// </summary>
    /// <param name="pathBase">The base that the app has set.</param>
    /// <param name="path">The rest of the decoded path.</param>
    /// <param name="expected">The address, or null.</param>
    [Theory(DisplayName = "CallerAddress: encodes the decoded path when the server gives no target")]
    [InlineData("", "/users/7", "https://api.test/users/7")]
    [InlineData("/base", "/a b", "https://api.test/base/a%20b")]
    [InlineData("", "/users/a%41", null)]
    [InlineData("", "", null)]
    public void Should_EncodeThePath_When_TheServerGivesNoTarget(string pathBase, string path, string? expected) =>
        Read(string.Empty, pathBase, path).Should().Be(expected);

    /// <summary>A host that cannot be read or written gives no address, and does not throw.</summary>
    /// <param name="host">The <c>Host</c> header.</param>
    [Theory(DisplayName = "CallerAddress: gives nothing for a host that is no name")]
    [InlineData("")]
    [InlineData("xn--")]
    [InlineData("xn--:443")]
    [InlineData("a..\u00e9")]
    [InlineData("api.test:port")]
    [InlineData("[::1")]
    public void Should_GiveNothing_When_TheHostIsNoName(string host) =>
        Read("//users.test/7", pathBase: null, "//users.test/7", request => request.Headers.Host = host).Should().BeNull();

    /// <summary>The scheme and the host are those that the request has when it is checked.</summary>
    [Fact(DisplayName = "CallerAddress: takes the scheme and the host from the request")]
    public void Should_UseTheSchemeAndTheHost_When_TheRequestHasThem() =>
        Read(
            "https://other.test/users/7",
            pathBase: null,
            "/users/7",
            request =>
            {
                request.Scheme = "http";
                request.Host = new HostString("m\u00fcnchen.test", 8080);
            }).Should().Be("http://xn--mnchen-3ya.test:8080/users/7");

    /// <summary>A proof never has a backslash in its address, because <see cref="Uri"/> reads it as a slash.</summary>
    /// <param name="address">The address of the request.</param>
    /// <param name="named">The address in the proof. With <c>%5C</c> for the backslash, it has the path of the request.</param>
    [Theory(DisplayName = "CallerAddress: finds no path in a proof with a backslash")]
    [InlineData("https://api.test/a%5Cb", "https://api.test/a\\b")]
    [InlineData("https://api.test/a%5C", "https://api.test/a\\?q=1")]
    public void Should_NotHaveThePath_When_TheProofHasABackslash(string address, string named)
    {
        var sent = new Uri(address);

        CallerAddress.HasPathOf(sent, named.Replace("\\", "%5C", StringComparison.Ordinal)).Should().BeTrue();
        CallerAddress.HasPathOf(sent, named).Should().BeFalse();
    }

    private static string? Read(string target, string? pathBase, string path, Action<HttpRequest>? change = null)
    {
        var context = new DefaultHttpContext();
        HttpRequest request = context.Request;
        request.Scheme = "https";
        request.Host = new HostString("api.test");
        request.PathBase = new PathString(pathBase);
        request.Path = new PathString(path);
        context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = target;
        change?.Invoke(request);

        return CallerAddress.Read(request) is { } address
            ? $"{address.Scheme}://{address.IdnHost}{(address.IsDefaultPort ? string.Empty : $":{address.Port}")}{address.AbsolutePath}"
            : null;
    }
}
