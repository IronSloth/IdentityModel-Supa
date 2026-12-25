using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the lifetime and the claims that a new token gets.</summary>
public class TokenContentTests
{
    /// <summary>The app's lifetime counts, and 10 minutes when it states none.</summary>
    [Theory(DisplayName = "AC-12: gives the right exp for")]
    [Trait("AC", "AC-12")]
    [InlineData(null, 600, Label = "no stated lifetime")]
    [InlineData(5 * 60, 300, Label = "5 minutes")]
    [InlineData(24 * 60 * 60, 86_400, Label = "24 hours")]
    public async Task Should_SetExp_When_LifetimeIsAllowed(int? lifetimeSeconds, long expected)
    {
        TimeSpan? lifetime = lifetimeSeconds is null ? null : TimeSpan.FromSeconds(lifetimeSeconds.Value);

        JsonObject claims = await MakeClaimsAsync(NewDescription(lifetime), TestClock.s_noon);

        (claims.ReadSeconds("exp") - claims.ReadSeconds("iat")).Should().Be(expected);
        claims.ReadSeconds("iat").Should().Be(TestClock.s_noon.ToUnixTimeSeconds());
    }

    /// <summary>A token that would never be current is not made.</summary>
    [Theory(DisplayName = "AC-12: refuses a lifetime of")]
    [Trait("AC", "AC-12")]
    [InlineData(0, Label = "0 seconds")]
    [InlineData(-1, Label = "-1 second")]
    public async Task Should_NameLifetime_When_LifetimeIsNotPositive(int seconds)
    {
        Func<Task> act = () => MakeClaimsAsync(NewDescription(TimeSpan.FromSeconds(seconds)), TestClock.s_noon);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*lifetime*");
    }

    /// <summary>A lifetime needs a whole second at least.</summary>
    [Fact(DisplayName = "E-6: refuses a lifetime under 1 second")]
    public async Task Should_NameLifetime_When_LifetimeIsUnderOneSecond()
    {
        Func<Task> act = () => MakeClaimsAsync(NewDescription(TimeSpan.FromMilliseconds(999)), TestClock.s_noon);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*lifetime*");
    }

    /// <summary>A lifetime that ends after the last possible time is refused, and nothing overflows.</summary>
    [Fact(DisplayName = "E-6: refuses a lifetime that is too long to write as a time")]
    public async Task Should_NameLifetime_When_LifetimeIsTooLong()
    {
        Func<Task> act = () => MakeClaimsAsync(NewDescription(TimeSpan.MaxValue), TestClock.s_noon);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*lifetime*");
    }

    /// <summary>A part of a second is cut off from the lifetime and from the clock's time, and never rounded up.</summary>
    [Fact(DisplayName = "E-6: cuts off a part of a second")]
    public async Task Should_CutOffPartOfASecond_When_LifetimeHasOne()
    {
        DateTimeOffset now = TestClock.s_noon.AddMilliseconds(900);

        JsonObject claims = await MakeClaimsAsync(NewDescription(TimeSpan.FromMilliseconds(90_900)), now);

        claims.ReadSeconds("iat").Should().Be(TestClock.s_noon.ToUnixTimeSeconds());
        (claims.ReadSeconds("exp") - claims.ReadSeconds("iat")).Should().Be(90);
    }

    /// <summary>Claims that other settings or the clock decide are refused by name.</summary>
    [Theory(DisplayName = "E-5: refuses among the claims")]
    [InlineData("iss", TestToken.Issuer, Label = "iss")]
    [InlineData("aud", TestToken.Audience, Label = "aud")]
    [InlineData("sub", "user-1", Label = "sub")]
    [InlineData("iat", 1_800_000_000L, Label = "iat")]
    [InlineData("exp", 1_800_000_000L, Label = "exp")]
    [InlineData("nbf", "tomorrow", Label = "nbf that is text")]
    [InlineData("nbf", 1.5, Label = "nbf with a part of a second")]
    [InlineData("nbf", true, Label = "nbf that is true")]
    [InlineData("jti", "", Label = "jti that is empty")]
    [InlineData("jti", " ", Label = "jti that is blank")]
    [InlineData("jti", 42, Label = "jti that is a number")]
    public async Task Should_NameClaim_When_ClaimIsNotAllowed(string name, object value)
    {
        TokenDescription description = NewDescription(null);
        description.Claims[name] = value;

        Func<Task> act = () => MakeClaimsAsync(description, TestClock.s_noon);

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().MatchRegex($@"\b{name}\b");
    }

    /// <summary>The two claims with a rule of their own are written when they follow it.</summary>
    [Fact(DisplayName = "E-5: writes an nbf and a jti of the right kind")]
    public async Task Should_WriteClaims_When_NbfAndJtiAreRight()
    {
        long notBefore = TestClock.s_noon.ToUnixTimeSeconds() + 30;
        TokenDescription description = NewDescription(null);
        description.Claims["nbf"] = notBefore;
        description.Claims["jti"] = "token-1";

        JsonObject claims = await MakeClaimsAsync(description, TestClock.s_noon);

        claims.ReadSeconds("nbf").Should().Be(notBefore);
        claims["jti"]?.GetValue<string>().Should().Be("token-1");
    }

    private static TokenDescription NewDescription(TimeSpan? lifetime) =>
        new() { Audience = TestToken.Audience, Subject = "user-1", Lifetime = lifetime };

    private static async Task<JsonObject> MakeClaimsAsync(TokenDescription description, DateTimeOffset now)
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key },
            new TestClock(now));

        string token = await creator.CreateSignedAsync(description, TestContext.Current.CancellationToken);

        return TestToken.ReadClaims(token);
    }
}
