using System.Text.Json;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="UnavailableIssuers"/>.</summary>
public class UnavailableIssuersTests
{
    private static readonly string s_token = MakeToken("https://issuer.test");
    private static readonly string s_otherToken = MakeToken("https://other.test");

    private static readonly TokenCheckResult s_accepted = new() { IsValid = true };
    private static readonly TokenCheckResult s_refused = TokenCheckResult.Refused("wrong");
    private static readonly TokenCheckResult s_unavailable = new() { Error = "no keys", IssuerUnavailable = true };
    private static readonly TokenCheckResult s_acceptedWithOldKeys = new() { IsValid = true, IssuerUnavailable = true };

    private readonly UnavailableIssuers _issuers = new();

    /// <summary>Results from an issuer whose keys were read are no outage.</summary>
    [Fact(DisplayName = "UnavailableIssuers: reports nothing while the keys can be read")]
    public void Should_ReportNoOutage_When_KeysWereRead()
    {
        _issuers.HasNewOutage(s_token, s_accepted).Should().BeFalse();
        _issuers.HasNewOutage(s_token, s_refused).Should().BeFalse();
    }

    /// <summary>An outage is new once, for refused and for accepted tokens together.</summary>
    [Fact(DisplayName = "UnavailableIssuers: reports one outage once")]
    public void Should_ReportOutageOnce_When_SeveralResultsShowIt()
    {
        _issuers.HasNewOutage(s_token, s_acceptedWithOldKeys).Should().BeTrue();

        _issuers.HasNewOutage(s_token, s_acceptedWithOldKeys).Should().BeFalse();
        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeFalse();
    }

    /// <summary>A token that is refused before its keys are needed does not end the outage.</summary>
    [Fact(DisplayName = "UnavailableIssuers: a refused token does not end an outage")]
    public void Should_KeepOutage_When_ATokenIsRefusedForAnotherReason()
    {
        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeTrue();
        _issuers.HasNewOutage("not a token", s_refused).Should().BeFalse();

        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeFalse();
    }

    /// <summary>After the issuer is back, the next outage is a new one.</summary>
    [Fact(DisplayName = "UnavailableIssuers: reports the next outage after the issuer was back")]
    public void Should_ReportOutageAgain_When_TheIssuerWasBack()
    {
        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeTrue();
        _issuers.HasNewOutage(s_token, s_accepted).Should().BeFalse();

        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeTrue();
    }

    /// <summary>Each issuer has its own outages.</summary>
    [Fact(DisplayName = "UnavailableIssuers: keeps issuers apart")]
    public void Should_KeepIssuersApart_When_OneIsAvailable()
    {
        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeTrue();
        _issuers.HasNewOutage(s_otherToken, s_accepted).Should().BeFalse();

        _issuers.HasNewOutage(s_token, s_unavailable).Should().BeFalse();
        _issuers.HasNewOutage(s_otherToken, s_unavailable).Should().BeTrue();
    }

    private static string MakeToken(string issuer) =>
        $"{Base64UrlEncoder.Encode("""{"alg":"ES384"}""")}.{Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { iss = issuer }))}.AAAA";
}
