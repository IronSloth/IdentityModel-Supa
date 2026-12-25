using System;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests which parameter the error names when a <see cref="TokenCreator"/> is built without a choice it needs.</summary>
public class LocalKeyParameterTests
{
    /// <summary>The choice is missing in the settings, so the error names the parameter that holds them.</summary>
    [Theory(DisplayName = "Token making: the error for a missing choice names the options for")]
    [InlineData(SigningAlgorithms.ES512, nameof(TokenCreatorOptions.AllowES512), Label = "ES512")]
    [InlineData(SigningAlgorithms.MLDsa65, nameof(TokenCreatorOptions.AllowMLDsa), Label = "ML-DSA-65")]
    public void Should_NameTheOptions_When_AChoiceIsMissing(string algorithm, string choice)
    {
        using var key = SigningKey.Generate(algorithm);
        var options = new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key };

        Action act = () => _ = new TokenCreator(options);

        act.Should().Throw<ArgumentException>().WithMessage($"*{choice}*").WithParameterName("options");
    }
}
