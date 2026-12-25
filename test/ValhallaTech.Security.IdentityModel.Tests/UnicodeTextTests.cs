using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests that a new token holds valid text exactly as the app gave it. Half of a surrogate pair cannot be written. In a
/// setting, in the name of a claim and in a claim that is one text, it gives an error that names the place. Deeper inside
/// a claim's value, .NET writes U+FFFD there, and two names that become the same by that give an error too.
/// </summary>
public class UnicodeTextTests
{
    /// <summary>Text with the first half of a surrogate pair, which is no valid Unicode.</summary>
    private const string Broken = "a\uD800b";

    /// <summary>What .NET writes for <see cref="Broken"/>.</summary>
    private const string Written = "a\uFFFDb";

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
        ["a claim that is one text"] = ((_, token) => token.Claims[Claim] = Broken, $"*claim {Claim} *Unicode*"),
        ["jti"] = ((_, token) => token.Claims["jti"] = Broken, "*claim jti *Unicode*"),
        ["a second half alone"] = ((_, token) => token.Subject = "\uDE00", "*Subject*"),
        ["a first half at the end"] = ((_, token) => token.Subject = "a\uD83D", "*Subject*"),
        ["two halves in the wrong order"] = ((_, token) => token.Subject = "\uDE00\uD83D", "*Subject*"),
    };

    /// <summary>
    /// Values with two names that .NET writes as the same name, and the same values without the second name.
    /// </summary>
    private static readonly Dictionary<string, (object Same, object Once)> s_sameNames = new()
    {
        ["a dictionary"] = (
            new Dictionary<string, object> { ["\uD800"] = 1, ["\uD801"] = 2 },
            new Dictionary<string, object> { ["\uD800"] = 1 }),
        ["a dictionary that also has the written name"] = (
            new Dictionary<string, object> { ["\uD800"] = 1, ["\uFFFD"] = 2 },
            new Dictionary<string, object> { ["\uD800"] = 1 }),
        ["a JSON node"] = (
            new JsonObject { ["\uD800"] = 1, ["\uD801"] = 2 },
            new JsonObject { ["\uD800"] = 1 }),
        ["a JSON node inside a dictionary"] = (
            new Dictionary<string, object> { ["a"] = new JsonObject { ["\uD800"] = 1, ["\uD801"] = 2 } },
            new Dictionary<string, object> { ["a"] = new JsonObject { ["\uD800"] = 1 } }),
    };

    /// <summary>One row for each setting.</summary>
    public static IEnumerable<TheoryDataRow<string>> Settings => TestRows.Named(s_settings.Keys);

    /// <summary>One row for each value with two names that become the same.</summary>
    public static IEnumerable<TheoryDataRow<string>> SameNames => TestRows.Named(s_sameNames.Keys);

    /// <summary>The error names the setting, and no token is made.</summary>
    [Theory(DisplayName = "TokenCreator: refuses half of a surrogate pair in")]
    [MemberData(nameof(Settings))]
    public async Task Should_NameSetting_When_TextIsNotValidUnicode(string setting)
    {
        (Action<TokenCreatorOptions, TokenDescription> breakSetting, string named) = s_settings[setting];

        Func<Task> act = () => MakeClaimsAsync(breakSetting);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage(named);
    }

    /// <summary>No token holds a name twice, also when the app gave two names that only .NET made the same.</summary>
    [Theory(DisplayName = "TokenCreator: refuses two names that are written as the same name in")]
    [MemberData(nameof(SameNames))]
    public async Task Should_NameClaim_When_TwoNamesInValueBecomeTheSame(string value)
    {
        (object same, object once) = s_sameNames[value];
        (await MakeClaimsAsync((_, token) => token.Claims[Claim] = once))[Claim]
            .Should().NotBeNull("the same value without the second name is allowed");

        Func<Task> act = () => MakeClaimsAsync((_, token) => token.Claims[Claim] = same);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*claim {Claim} *");
    }

    /// <summary>Deeper inside a claim's value, .NET decides what is written.</summary>
    [Fact(DisplayName = "TokenCreator: writes U+FFFD for half of a surrogate pair deeper inside a claim's value")]
    public async Task Should_WriteReplacement_When_TextDeeperInValueIsNotValidUnicode()
    {
        JsonObject claims = await MakeClaimsAsync((_, token) =>
        {
            token.Claims["list"] = new[] { Broken };
            token.Claims["dictionary"] = new Dictionary<string, object> { ["a"] = Broken };
            token.Claims["node"] = new JsonObject { ["a"] = Broken };
        });

        claims["list"]?[0]?.GetValue<string>().Should().Be(Written);
        claims["dictionary"]?["a"]?.GetValue<string>().Should().Be(Written);
        claims["node"]?["a"]?.GetValue<string>().Should().Be(Written);
    }

    /// <summary>JSON that the app read elsewhere can hold such text as an escape. It gives an error and no token.</summary>
    [Theory(DisplayName = "TokenCreator: names a claim given as a JSON element with half of a surrogate pair in")]
    [InlineData("role", "\"\\uD800\"", Label = "its text")]
    [InlineData("role", "{\"a\":\"\\uD800\"}", Label = "a text inside it")]
    [InlineData("role", "{\"\\uD800\":1}", Label = "a name inside it")]
    [InlineData("jti", "\"\\uD800\"", Label = "jti")]
    public async Task Should_NameClaim_When_JsonElementHoldsTextThatIsNotValidUnicode(string claim, string json)
    {
        Func<Task> act = () => MakeClaimsAsync((_, token) => token.Claims[claim] = JsonElement.Parse(json));

        await act.Should().ThrowAsync<ArgumentException>().WithMessage($"*claim {claim} *");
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
