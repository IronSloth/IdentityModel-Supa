using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests what a <see cref="TokenCreator"/> requires before it makes a token. Every test first shows that a token is made
/// from the same input in its right form.
/// </summary>
public class GuardTokenMakingTests
{
    /// <summary>A token always names its issuer.</summary>
    [Theory(DisplayName = "Token making: needs an issuer that is not")]
    [InlineData(null, Label = "missing")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "blank")]
    public void Should_NameIssuer_When_IssuerIsMissing(string? issuer)
    {
        using var key = SigningKey.Generate();
        var options = new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key };
        Action act = () => _ = new TokenCreator(options);
        act.Should().NotThrow();

        options.Issuer = issuer;

        act.Should().Throw<ArgumentException>().WithMessage($"*{nameof(TokenCreatorOptions.Issuer)} is required*");
    }

    /// <summary>A token always names the API that it is for.</summary>
    [Theory(DisplayName = "Token making: needs an audience that is not")]
    [InlineData(null, Label = "missing")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "blank")]
    public Task Should_NameAudience_When_AudienceIsMissing(string? audience) =>
        ShouldRefuseAsync(token => token.Audience = audience, $"*{nameof(TokenDescription.Audience)} is required*");

    /// <summary>A token always has a type.</summary>
    [Theory(DisplayName = "Token making: needs a token type that is not")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "blank")]
    public Task Should_NameTokenType_When_TokenTypeIsEmpty(string tokenType) =>
        ShouldRefuseAsync(token => token.TokenType = tokenType, $"*{nameof(TokenDescription.TokenType)}*");

    /// <summary>A value of a .NET type that JSON has no form for is an error that names the claim.</summary>
    [Fact(DisplayName = "Token making: names a claim whose type has no JSON form")]
    public Task Should_NameClaim_When_ValueHasNoJsonForm() =>
        ShouldRefuseAsync(token => token.Claims["role"] = typeof(string), "*role*");

    /// <summary>A canceled call makes no token.</summary>
    [Fact(DisplayName = "Token making: makes no token when it was canceled")]
    public async Task Should_ThrowOperationCanceled_When_CallIsCanceled()
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key });
        var token = new TokenDescription { Audience = TestToken.Audience };
        (await creator.CreateSignedAsync(token, TestContext.Current.CancellationToken)).Should().NotBeEmpty();

        Func<Task> act = () => creator.CreateSignedAsync(token, new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    /// <summary>Makes a token from a right description, changes the description, and expects an error.</summary>
    private static async Task ShouldRefuseAsync(Action<TokenDescription> change, string message)
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key });
        var token = new TokenDescription { Audience = TestToken.Audience, Claims = { ["role"] = "reader" } };
        Func<Task> act = () => creator.CreateSignedAsync(token, TestContext.Current.CancellationToken);
        await act.Should().NotThrowAsync();

        change(token);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage(message);
    }
}
