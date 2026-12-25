using System;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests when a <see cref="TokenCreator"/> checks the app's choices for a key in the app's memory.</summary>
public class LocalKeyChoiceTests
{
    /// <summary>
    /// The algorithm of such a key is known from the start, so a missing choice is an error before the first token.
    /// </summary>
    [Fact(DisplayName = "Token making: names the missing choice for a local key when the creator is built")]
    public void Should_NameTheChoice_When_ACreatorIsBuiltWithoutIt()
    {
        using var key = SigningKey.Generate(SigningAlgorithms.ES512);
        var options = new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key, AllowES512 = true };
        Action act = () => _ = new TokenCreator(options);
        act.Should().NotThrow();

        options.AllowES512 = false;

        act.Should().Throw<ArgumentException>().WithMessage($"*{nameof(TokenCreatorOptions.AllowES512)}*");
    }
}
