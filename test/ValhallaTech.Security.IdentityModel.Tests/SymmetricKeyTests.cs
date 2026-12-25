using System;
using System.Text;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests that a key made from text is refused wherever a signing or checking key goes in. A JSON Web Key is the only form
/// in which it can be given at all.
/// </summary>
[Trait("AC", "AC-14")]
public class SymmetricKeyTests
{
    private const string KeyId = "text-key";

    /// <summary>A signing key cannot be read from text. The error names the key's algorithm, if it has one.</summary>
    [Theory(DisplayName = "AC-14 T-15: FromJsonWebKey refuses a key made from text")]
    [InlineData("HS256", Label = "with alg HS256")]
    [InlineData("ES384", Label = "with alg ES384")]
    [InlineData(null, Label = "without alg")]
    public void Should_RefuseSigningKey_When_KeyIsMadeFromText(string? algorithm)
    {
        Action act = () => SigningKey.FromJsonWebKey(NewTextKey(algorithm)).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage($"*{algorithm}*");
    }

    /// <summary>A key made from text cannot check the main issuer's tokens.</summary>
    [Theory(DisplayName = "AC-14 T-15: IssuerKeys refuses a key made from text")]
    [InlineData("HS256", Label = "with alg HS256")]
    [InlineData("ES384", Label = "with alg ES384")]
    [InlineData(null, Label = "without alg")]
    public void Should_RefuseIssuerKey_When_KeyIsMadeFromText(string? algorithm)
    {
        TokenValidatorOptions options = NewOptions();
        options.IssuerKeys.Add(NewTextKey(algorithm));

        Action act = () => _ = new TokenValidator(options);

        act.Should().Throw<ArgumentException>().WithMessage($"*{KeyId}*");
    }

    /// <summary>A key made from text cannot check an outside provider's tokens.</summary>
    [Theory(DisplayName = "AC-14 T-15: OutsideProvider.Keys refuses a key made from text")]
    [InlineData("HS256", Label = "with alg HS256")]
    [InlineData("RS256", Label = "with alg RS256")]
    [InlineData(null, Label = "without alg")]
    public void Should_RefuseProviderKey_When_KeyIsMadeFromText(string? algorithm)
    {
        TokenValidatorOptions options = NewOptions();
        options.OutsideProviders.Add(
            new OutsideProvider("https://provider.test", "RS256") { Keys = { NewTextKey(algorithm) } });

        Action act = () => _ = new TokenValidator(options);

        act.Should().Throw<ArgumentException>().WithMessage($"*{KeyId}*");
    }

    private static TokenValidatorOptions NewOptions() => new()
    {
        Issuer = TestToken.Issuer,
        Audience = TestToken.Audience,
        IssuerKeys = { TestKeys.NewPublic("k1").ToJsonWebKey() },
    };

    /// <summary>Makes the 64-character text key of AC-14.</summary>
    private static JsonWebKey NewTextKey(string? algorithm)
    {
        const string Words = "correct-horse-battery-staple-";
        string text = string.Concat(Words, Words, Words)[..64];

        return TestKeys.Random("oct", KeyId, algorithm)
            .With("k", TestKeys.Encode(Encoding.UTF8.GetBytes(text)))
            .ToJsonWebKey();
    }
}
