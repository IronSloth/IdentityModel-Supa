using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests that a new token holds every text exactly as the app gave it. Text with half of a surrogate pair cannot be
/// written, so it gives an error that names the setting or the claim.
/// </summary>
public class UnicodeTextTests
{
    /// <summary>Text with the first half of a surrogate pair, which is no valid Unicode.</summary>
    private const string Broken = "a\uD800b";

    /// <summary>Valid text: an accent, a whole surrogate pair, and the character that stands for unreadable text.</summary>
    private const string Whole = "é-\uD83D\uDE00-\uFFFD";

    private const string Claim = "role";

    /// <summary>The settings of a token and of its creator, each with the part of the error that names it.</summary>
    private static readonly Dictionary<string, (Action<TokenCreatorOptions, TokenDescription> Break, string Named)> s_settings = new()
    {
        ["the issuer"] = ((options, _) => options.Issuer = Broken, "*Issuer*"),
        ["the audience"] = ((_, token) => token.Audience = Broken, "*Audience*"),
        ["the subject"] = ((_, token) => token.Subject = Broken, "*Subject*"),
        ["the token type"] = ((_, token) => token.TokenType = Broken, "*TokenType*"),
        ["the name of a claim"] = ((_, token) => token.Claims[Broken] = 1, $"*claim {Broken}*"),
        ["a second half alone"] = ((_, token) => token.Subject = "\uDE00", "*Subject*"),
        ["a first half at the end"] = ((_, token) => token.Subject = "a\uD83D", "*Subject*"),
        ["two halves in the wrong order"] = ((_, token) => token.Subject = "\uDE00\uD83D", "*Subject*"),
    };

    /// <summary>Values of a claim that hold such text, at any depth and in every form that an app can give.</summary>
    private static readonly Dictionary<string, Func<object>> s_values = new()
    {
        ["text"] = () => Broken,
        ["one character"] = () => '\uD800',
        ["a list"] = () => new[] { "a", Broken },
        ["a dictionary"] = () => new Dictionary<string, object> { ["a"] = Broken },
        ["a name in a dictionary"] = () => new Dictionary<string, object> { [Broken] = 1 },
        ["an object"] = () => new { Text = Broken },
        ["a JSON value"] = () => JsonValue.Create(Broken),
        ["a JSON object"] = () => new JsonObject { ["a"] = new JsonArray(Broken) },
        ["a name in a JSON object"] = () => new JsonObject { [Broken] = 1 },
        ["a JSON object in a dictionary"] = () => new Dictionary<string, object> { ["a"] = new JsonObject { ["b"] = Broken } },
    };

    /// <summary>One row for each setting.</summary>
    public static IEnumerable<TheoryDataRow<string>> Settings => TestRows.Named(s_settings.Keys);

    /// <summary>One row for each form of a claim's value.</summary>
    public static IEnumerable<TheoryDataRow<string>> Values => TestRows.Named(s_values.Keys);

    /// <summary>The error names the setting, and no token is made.</summary>
    [Theory(DisplayName = "TokenCreator: refuses half of a surrogate pair in")]
    [MemberData(nameof(Settings))]
    public async Task Should_NameSetting_When_TextIsNotValidUnicode(string setting)
    {
        (Action<TokenCreatorOptions, TokenDescription> breakSetting, string named) = s_settings[setting];

        Func<Task> act = () => MakeClaimsAsync(breakSetting);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage(named);
    }

    /// <summary>The error names the claim, and no token is made.</summary>
    [Theory(DisplayName = "TokenCreator: refuses half of a surrogate pair in a claim that is")]
    [MemberData(nameof(Values))]
    public async Task Should_NameClaim_When_ValueHoldsTextThatIsNotValidUnicode(string value)
    {
        Func<Task> act = () => MakeClaimsAsync((_, token) => token.Claims[Claim] = s_values[value]());

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*claim {Claim} *");
    }

    /// <summary>A key ID goes into every token and into the published key, so the key itself refuses it.</summary>
    [Fact(DisplayName = "SigningKey: refuses half of a surrogate pair in the key ID")]
    public void Should_NameKeyId_When_KeyIdIsNotValidUnicode()
    {
        using ECDsa key = TestKeys.NewP384();

        Action act = () => SigningKey.FromECDsa(key, keyId: Broken).Dispose();

        act.Should().Throw<ArgumentException>().WithMessage("*key ID*").WithParameterName("keyId");
    }

    /// <summary>Every valid text is written as it is, in each place.</summary>
    [Fact(DisplayName = "TokenCreator: writes every valid text unchanged")]
    public async Task Should_WriteTextUnchanged_When_TextIsValidUnicode()
    {
        JsonObject claims = await MakeClaimsAsync((options, token) =>
        {
            options.Issuer = Whole;
            token.Audience = Whole;
            token.Subject = Whole;
            token.TokenType = Whole;
            token.Claims[Whole] = Whole;
            token.Claims["list"] = new[] { Whole };
            token.Claims["node"] = new JsonObject { [Whole] = Whole };
        });

        claims["iss"]?.GetValue<string>().Should().Be(Whole);
        claims["aud"]?.GetValue<string>().Should().Be(Whole);
        claims["sub"]?.GetValue<string>().Should().Be(Whole);
        claims[Whole]?.GetValue<string>().Should().Be(Whole);
        claims["list"]?[0]?.GetValue<string>().Should().Be(Whole);
        claims["node"]?[Whole]?.GetValue<string>().Should().Be(Whole);
    }

    /// <summary>Makes a token from good settings that the test changed, and reads its claims.</summary>
    private static async Task<JsonObject> MakeClaimsAsync(Action<TokenCreatorOptions, TokenDescription> change)
    {
        using var key = SigningKey.Generate();
        var options = new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key };
        var token = new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" };
        change(options, token);
        var creator = new TokenCreator(options, new TestClock(TestClock.s_noon));

        return TestToken.ReadClaims(await creator.CreateSignedAsync(token, TestContext.Current.CancellationToken));
    }
}
