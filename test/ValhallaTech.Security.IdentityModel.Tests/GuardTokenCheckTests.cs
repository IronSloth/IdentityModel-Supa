using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests what a <see cref="TokenValidator"/> requires of its settings and of a token, when the app gave the issuer's keys.
/// Every test first shows that the same input is accepted in its right form.
/// </summary>
public class GuardTokenCheckTests
{
    /// <summary>The issuer is required, also when the app gave the keys and no address is needed.</summary>
    [Theory(DisplayName = "Validator settings: need an issuer beside given keys that is not")]
    [InlineData(null, Label = "missing")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "blank")]
    public void Should_NameIssuer_When_GivenKeysHaveNoIssuer(string? issuer)
    {
        using ECDsa key = TestKeys.NewP384();
        TokenValidatorOptions options = OptionsWithKey(key);
        Action act = () => _ = new TokenValidator(options);
        act.Should().NotThrow();

        options.Issuer = issuer;

        act.Should().Throw<ArgumentException>().WithMessage($"*{nameof(TokenValidatorOptions.Issuer)} is required*");
    }

    /// <summary>A token type is text that is not blank. Only null stands for access tokens.</summary>
    [Fact(DisplayName = "Validator settings: need a token type that is not blank")]
    public void Should_NameTokenType_When_TokenTypeIsBlank()
    {
        using ECDsa key = TestKeys.NewP384();
        TokenValidatorOptions options = OptionsWithKey(key);
        options.TokenType = "at+jwt";
        Action act = () => _ = new TokenValidator(options);
        act.Should().NotThrow();

        options.TokenType = " ";

        act.Should().Throw<ArgumentException>().WithMessage($"*{nameof(TokenValidatorOptions.TokenType)}*");
    }

    /// <summary>An outside provider has an issuer that is not blank.</summary>
    [Theory(DisplayName = "Outside provider: needs an issuer that is not")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "blank")]
    public void Should_NameIssuer_When_ProviderIssuerIsBlank(string issuer)
    {
        Action control = () => _ = new OutsideProvider("https://provider.test", "RS256");
        control.Should().NotThrow();

        Action act = () => _ = new OutsideProvider(issuer, "RS256");

        act.Should().Throw<ArgumentException>().WithParameterName(nameof(issuer));
    }

    /// <summary>The issuer in a token is the one in the settings, letter case included.</summary>
    [Fact(DisplayName = "Token check: compares the issuer with its letter case")]
    public async Task Should_RefuseToken_When_IssuerDiffersInLetterCase()
    {
        using ECDsa key = TestKeys.NewP384();
        TokenValidatorOptions options = OptionsWithKey(key);
        string token = TestToken.Sign(key, "k1");
        (await CheckAsync(options, token)).IsValid.Should().BeTrue();

        options.Issuer = "https://ISSUER.test";
        TokenCheckResult result = await CheckAsync(options, token);

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
    }

    /// <summary>A canceled check gives no result, also when nothing has to be read for it.</summary>
    [Fact(DisplayName = "Token check: gives no result when it was canceled")]
    public async Task Should_ThrowOperationCanceled_When_CheckIsCanceled()
    {
        using ECDsa key = TestKeys.NewP384();
        var validator = new TokenValidator(OptionsWithKey(key), new TestClock(TestClock.s_noon));
        string token = TestToken.Sign(key, "k1");
        (await validator.CheckAsync(token, TestContext.Current.CancellationToken)).IsValid.Should().BeTrue();

        Func<Task> act = () => validator.CheckAsync(token, new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>A claim that holds half of a surrogate pair is no text. The token is refused, and nothing is thrown.</summary>
    [Fact(DisplayName = "Token check: refuses a token with a claim that is no text")]
    public async Task Should_RefuseToken_When_ClaimIsNoText()
    {
        using ECDsa key = TestKeys.NewP384();
        TokenValidatorOptions options = OptionsWithKey(key);
        (await CheckAsync(options, SignWithRole(key, "reader"))).IsValid.Should().BeTrue();

        TokenCheckResult result = await CheckAsync(options, SignWithRole(key, @"\uD800"));

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
        result.Error.Should().Be("The token's claims cannot be read.");
    }

    private static TokenValidatorOptions OptionsWithKey(ECDsa key) => new()
    {
        Issuer = TestToken.Issuer,
        Audience = TestToken.Audience,
        IssuerKeys = { TestKeys.Public(key, "k1", "ES384").ToJsonWebKey() },
    };

    private static Task<TokenCheckResult> CheckAsync(TokenValidatorOptions options, string token) =>
        new TokenValidator(options, new TestClock(TestClock.s_noon))
            .CheckAsync(token, TestContext.Current.CancellationToken);

    /// <summary>Makes a token that is right in every way, with a list of one role.</summary>
    /// <param name="key">The key <c>k1</c>.</param>
    /// <param name="role">The role as JSON writes it, without its quotation marks.</param>
    private static string SignWithRole(ECDsa key, string role)
    {
        long now = TestClock.s_noon.ToUnixTimeSeconds();
        string header = """{"alg":"ES384","kid":"k1","typ":"at+jwt"}""";
        string claims = $$"""
            {"iss":"{{TestToken.Issuer}}","aud":"{{TestToken.Audience}}","iat":{{now}},"exp":{{now + 600}},"role":["{{role}}"]}
            """;
        string content = $"{TestToken.Encode(header)}.{TestToken.Encode(claims)}";

        return $"{content}.{TestKeys.Encode(key.SignData(Encoding.ASCII.GetBytes(content), HashAlgorithmName.SHA384))}";
    }
}
