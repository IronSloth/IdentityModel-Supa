using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the subject and the start (<c>nbf</c>) of a new token. A wrong one gives an error that names it.</summary>
public class SubjectAndStartTests
{
    private const string NotBefore = "nbf";

    private static readonly long s_now = TestClock.s_noon.ToUnixTimeSeconds();

    /// <summary>A subject that is there says who the token is about.</summary>
    [Theory(DisplayName = "TokenCreator: refuses a subject that is")]
    [InlineData("", Label = "empty")]
    [InlineData(" ", Label = "one space")]
    [InlineData(" \t\r\n", Label = "only white space")]
    public async Task Should_NameSubject_When_SubjectIsBlank(string subject)
    {
        TokenDescription description = NewDescription("user-1");
        JsonObject control = await MakeClaimsAsync(description);
        control["sub"]?.GetValue<string>().Should().Be("user-1");
        description.Subject = subject;

        Func<Task> act = () => MakeClaimsAsync(description);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*Subject*");
    }

    /// <summary>A token does not need a subject.</summary>
    [Fact(DisplayName = "TokenCreator: leaves out sub when the subject is null")]
    public async Task Should_LeaveOutSub_When_SubjectIsNull()
    {
        JsonObject claims = await MakeClaimsAsync(NewDescription(null));

        claims.ContainsKey("sub").Should().BeFalse();
    }

    /// <summary>A token that starts after its end would never be current. One that starts at its end is still made.</summary>
    [Theory(DisplayName = "TokenCreator: refuses an nbf that is later than exp by")]
    [InlineData(null, 600, 1, Label = "1 second with no stated lifetime")]
    [InlineData(60, 60, 1, Label = "1 second with a lifetime of 60 seconds")]
    [InlineData(60, 60, 540, Label = "9 minutes with a lifetime of 60 seconds")]
    public async Task Should_NameNbf_When_TokenStartsAfterItsEnd(int? lifetimeSeconds, long expiresAfter, long tooLate)
    {
        TokenDescription description = NewDescription("user-1");
        description.Lifetime = lifetimeSeconds is null ? null : TimeSpan.FromSeconds(lifetimeSeconds.Value);
        description.Claims[NotBefore] = s_now + expiresAfter;
        JsonObject control = await MakeClaimsAsync(description);
        control.ReadSeconds(NotBefore).Should().Be(control.ReadSeconds("exp"));
        description.Claims[NotBefore] = s_now + expiresAfter + tooLate;

        Func<Task> act = () => MakeClaimsAsync(description);

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().MatchRegex(@"\bnbf\b");
    }

    /// <summary>The largest number is a start after every end, and nothing overflows.</summary>
    [Fact(DisplayName = "TokenCreator: refuses the largest possible nbf")]
    public async Task Should_NameNbf_When_NbfIsTheLargestNumber()
    {
        TokenDescription description = NewDescription("user-1");
        description.Claims[NotBefore] = long.MaxValue;

        Func<Task> act = () => MakeClaimsAsync(description);

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().MatchRegex(@"\bnbf\b");
    }

    private static TokenDescription NewDescription(string? subject) =>
        new() { Audience = TestToken.Audience, Subject = subject };

    private static async Task<JsonObject> MakeClaimsAsync(TokenDescription description)
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key },
            new TestClock(TestClock.s_noon));

        return TestToken.ReadClaims(
            await creator.CreateSignedAsync(description, TestContext.Current.CancellationToken));
    }
}
