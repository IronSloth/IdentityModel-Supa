using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Tests <see cref="UnavailableIssuers"/> with encrypted tokens, which do not show their issuer.</summary>
public class EncryptedOutageTests
{
    private const string EncryptedToken = "e30.AAAA.AAAA.AAAA.AAAA";

    private readonly UnavailableIssuers _issuers = new();

    /// <summary>The issuer comes from the check, so each issuer has its own outage.</summary>
    [Fact(DisplayName = "UnavailableIssuers: counts the outage of each issuer of encrypted tokens")]
    public void Should_KeepIssuersApart_When_TokensAreEncrypted()
    {
        HasNewOutage(Unavailable("https://issuer-1.test")).Should().BeTrue();
        HasNewOutage(Unavailable("https://issuer-2.test")).Should().BeTrue("it is another issuer");
        HasNewOutage(Unavailable("https://issuer-1.test")).Should().BeFalse("it is the same outage");

        HasNewOutage(new TokenCheckResult { IsValid = true, Issuer = "https://issuer-1.test" }).Should().BeFalse();

        HasNewOutage(Unavailable("https://issuer-2.test")).Should().BeFalse("only the other issuer is back");
        HasNewOutage(Unavailable("https://issuer-1.test")).Should().BeTrue("this is the next outage");
    }

    private static TokenCheckResult Unavailable(string issuer) => new() { IssuerUnavailable = true, Issuer = issuer };

    private bool HasNewOutage(TokenCheckResult result) => _issuers.HasNewOutage(EncryptedToken, result);
}
