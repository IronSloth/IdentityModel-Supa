using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Unit tests of <see cref="ChallengeWriter"/>.</summary>
public class ChallengeWriterTests
{
    /// <summary>A request without a token learns the scheme, and that nothing is wrong yet.</summary>
    [Fact(DisplayName = "ChallengeWriter: gives the scheme alone when there was no token")]
    public void Should_WriteSchemeAlone_When_ThereWasNoToken()
    {
        string challenge = ChallengeWriter.WriteBearer(isTokenRefused: false);

        challenge.Should().Be("Bearer");
    }

    /// <summary>A refused token gets the one error that every refusal has.</summary>
    [Fact(DisplayName = "ChallengeWriter: gives the invalid_token error when a token was refused")]
    public void Should_WriteInvalidToken_When_TokenWasRefused()
    {
        string challenge = ChallengeWriter.WriteBearer(isTokenRefused: true);

        challenge.Should().Be("Bearer error=\"invalid_token\"");
    }
}
