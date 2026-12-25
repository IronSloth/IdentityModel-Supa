using System.Text.Json;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Tests <see cref="UnavailableIssuers"/> with checks that end in another order than their reads.</summary>
public class OutageOrderTests
{
    private static readonly string s_token = MakeToken("https://issuer.test");
    private static readonly string s_otherToken = MakeToken("https://other.test");

    private readonly UnavailableIssuers _issuers = new();

    /// <summary>A check that looked for its key before the outage does not end the outage.</summary>
    [Fact(DisplayName = "UnavailableIssuers: an accepted token from before the outage does not end it")]
    public void Should_KeepOutage_When_AnOlderCheckEndsLater()
    {
        HasNewOutage(Unavailable(read: 2)).Should().BeTrue();
        HasNewOutage(Accepted(read: 1)).Should().BeFalse();

        HasNewOutage(Unavailable(read: 2)).Should().BeFalse("it is the same outage");
    }

    /// <summary>A check that saw the outage and ends after it is over does not start a new one.</summary>
    [Fact(DisplayName = "UnavailableIssuers: a result from an outage that is over starts no new one")]
    public void Should_ReportNothing_When_AResultOfAnOldOutageComesLater()
    {
        HasNewOutage(Unavailable(read: 2)).Should().BeTrue();
        HasNewOutage(Accepted(read: 3)).Should().BeFalse();

        HasNewOutage(Unavailable(read: 2)).Should().BeFalse("that outage is over");
        HasNewOutage(Unavailable(read: 4)).Should().BeTrue("this is the next outage");
    }

    /// <summary>Two issuers are down at the same time, and only one comes back.</summary>
    [Fact(DisplayName = "UnavailableIssuers: two issuers that are down each have their own outages")]
    public void Should_WarnForEachIssuer_When_TwoAreDownAtTheSameTime()
    {
        HasNewOutage(Unavailable(read: 2)).Should().BeTrue();
        _issuers.HasNewOutage(s_otherToken, Unavailable(read: 2)).Should().BeTrue("the other issuer is down too");

        HasNewOutage(Accepted(read: 3)).Should().BeFalse();
        HasNewOutage(Unavailable(read: 4)).Should().BeTrue("the first issuer is down again");
        _issuers.HasNewOutage(s_otherToken, Unavailable(read: 4)).Should().BeFalse("its outage never ended");

        HasNewOutage(Accepted(read: 5)).Should().BeFalse();
        _issuers.HasNewOutage(s_otherToken, Accepted(read: 5)).Should().BeFalse();
        _issuers.HasNewOutage(s_otherToken, Unavailable(read: 6)).Should().BeTrue("the other issuer had come back");
    }

    private static string MakeToken(string issuer) =>
        $"{Base64UrlEncoder.Encode("""{"alg":"ES384"}""")}."
        + $"{Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { iss = issuer }))}.AAAA";

    private static TokenCheckResult Accepted(long read) => new() { IsValid = true, IssuerReadNumber = read };

    private static TokenCheckResult Unavailable(long read) =>
        new() { IsValid = true, IssuerUnavailable = true, IssuerReadNumber = read };

    private bool HasNewOutage(TokenCheckResult result) => _issuers.HasNewOutage(s_token, result);
}
