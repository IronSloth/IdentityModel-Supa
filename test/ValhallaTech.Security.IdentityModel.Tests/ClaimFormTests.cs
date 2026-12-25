using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the form of a token's claims: one JSON object, every name once, and times that are numbers. Each token is signed
/// with the right key, so only its claims decide. Each refusal test first accepts the token in its right form.
/// </summary>
public class ClaimFormTests
{
    private static readonly long s_now = TestClock.s_noon.ToUnixTimeSeconds();

    private static readonly string[] s_times = ["exp", "nbf", "iat"];

    /// <summary>The claims of a good token. Each case changes this text.</summary>
    private static readonly string s_claims =
        $$"""{"iss":"{{TestToken.Issuer}}","aud":"{{TestToken.Audience}}","sub":"user-1","iat":{{s_now}},"exp":{{s_now + 600}}}""";

    /// <summary>Claims with a name twice in one object, and the same claims with that name once.</summary>
    private static readonly Dictionary<string, (string Repeated, string Once)> s_repeats = new()
    {
        ["a claim twice"] = (With(""" "role":"a","role":"b" """), With(""" "role":"a" """)),
        ["a claim twice with the same value"] = (With(""" "sub":"user-1" """), s_claims),
        ["a claim twice and once escaped"] = (With(""" "role":"a","\u0072ole":"b" """), With(""" "role":"a" """)),
        ["a time twice"] = (With($"\"exp\":{s_now + 600}"), s_claims),
        ["a name twice in an object"] = (
            With(""" "address":{"city":"a","city":"b"} """),
            With(""" "address":{"city":"a"} """)),
        ["a name twice in an object in a list"] = (
            With(""" "list":[{"a":1},{"a":1,"a":2}] """),
            With(""" "list":[{"a":1},{"a":1}] """)),
        ["a name twice three objects down"] = (
            With(""" "a":{"b":{"c":{"d":1,"d":2}}} """),
            With(""" "a":{"b":{"c":{"d":1}}} """)),
    };

    /// <summary>What a time can be in JSON when it is not a number. NOW stands for the right time.</summary>
    private static readonly Dictionary<string, string> s_notNumbers = new()
    {
        ["a number in quotes"] = "\"NOW\"",
        ["text"] = "\"2026-12-24T12:00:00Z\"",
        ["empty text"] = "\"\"",
        ["null"] = "null",
        ["true"] = "true",
        ["a list"] = "[NOW]",
        ["an object"] = """{"time":NOW}""",
    };

    /// <summary>Texts that are not exactly one JSON object.</summary>
    private static readonly Dictionary<string, string> s_notOneObject = new()
    {
        ["no text"] = "",
        ["a second object after the first"] = s_claims + "{}",
        ["a second object after a space"] = s_claims + " {}",
        ["a letter after the object"] = s_claims + "x",
        ["a closing bracket after the object"] = s_claims + "}",
        ["a zero byte after the object"] = s_claims + "\0",
        ["a comment after the object"] = s_claims + "/* */",
        ["a comma after the last claim"] = $"{s_claims[..^1]},}}",
        ["a list with the object"] = $"[{s_claims}]",
        ["the object as text"] = "\"{}\"",
        ["null"] = "null",
        ["a number"] = "1",
    };

    /// <summary>Claims that keep every rule, though they come close to breaking one.</summary>
    private static readonly Dictionary<string, string> s_right = new()
    {
        ["spaces and line breaks around the object"] = $" \r\n{s_claims}\n ",
        ["one name in two objects"] = With(""" "sub_id":{"sub":"a"},"list":[{"sub":"b"},{"sub":"c"}] """),
        ["two names that differ in letter case"] = With(""" "role":"a","Role":"b" """),
        ["an exp with a part of a second"] = WithTime("exp", $"{s_now + 600}.5"),
        ["a time that is text inside another claim"] = With(""" "event":{"exp":"soon"} """),
    };

    /// <summary>One row for each repeated name.</summary>
    public static IEnumerable<TheoryDataRow<string>> Repeats => TestRows.Named(s_repeats.Keys);

    /// <summary>One row for each time claim and each wrong kind of value.</summary>
    public static IEnumerable<TheoryDataRow<string, string>> WrongTimes =>
        from claim in s_times
        from kind in s_notNumbers.Keys
        select new TheoryDataRow<string, string>(claim, kind) { Label = $"{claim} that is {kind}" };

    /// <summary>One row for each text that is not one object.</summary>
    public static IEnumerable<TheoryDataRow<string>> OtherTexts => TestRows.Named(s_notOneObject.Keys);

    /// <summary>One row for each text that is right.</summary>
    public static IEnumerable<TheoryDataRow<string>> RightClaims => TestRows.Named(s_right.Keys);

    /// <summary>A name that is there twice has no single value, at any depth.</summary>
    [Theory(DisplayName = "TokenValidator: refuses claims with")]
    [MemberData(nameof(Repeats))]
    public Task Should_RefuseToken_When_ClaimsRepeatAName(string name) =>
        ShouldRefuseAsync(s_repeats[name].Repeated, s_repeats[name].Once);

    /// <summary>A time is a JSON number and nothing else.</summary>
    [Theory(DisplayName = "TokenValidator: refuses")]
    [MemberData(nameof(WrongTimes))]
    public Task Should_RefuseToken_When_TimeIsNotANumber(string claim, string kind)
    {
        string time = $"{(claim == "exp" ? s_now + 600 : s_now)}";

        return ShouldRefuseAsync(
            WithTime(claim, s_notNumbers[kind].Replace("NOW", time, StringComparison.Ordinal)),
            WithTime(claim, time));
    }

    /// <summary>The claims are one JSON object, with nothing before or after it.</summary>
    [Theory(DisplayName = "TokenValidator: refuses claims that are")]
    [MemberData(nameof(OtherTexts))]
    public Task Should_RefuseToken_When_ClaimsAreNotOneObject(string name) =>
        ShouldRefuseAsync(s_notOneObject[name], s_claims);

    /// <summary>The rules refuse nothing else.</summary>
    [Theory(DisplayName = "TokenValidator: accepts claims with")]
    [MemberData(nameof(RightClaims))]
    public async Task Should_AcceptToken_When_ClaimsKeepTheRules(string name)
    {
        using ECDsa key = TestKeys.NewP384();

        TokenCheckResult result = await CheckAsync(key, s_right[name]);

        result.IsValid.Should().BeTrue();
    }

    private static async Task ShouldRefuseAsync(string claims, string rightClaims)
    {
        using ECDsa key = TestKeys.NewP384();
        TokenCheckResult control = await CheckAsync(key, rightClaims);
        control.IsValid.Should().BeTrue("the same token in its right form is accepted");

        TokenCheckResult result = await CheckAsync(key, claims);

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
        result.Error.Should().NotBeNullOrWhiteSpace();
    }

    private static Task<TokenCheckResult> CheckAsync(ECDsa key, string claims)
    {
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                IssuerKeys = { TestKeys.Public(key, "k1", SigningAlgorithms.ES384).ToJsonWebKey() },
            },
            new TestClock(TestClock.s_noon));

        string content = $"{TestToken.Encode("""{"alg":"ES384","kid":"k1","typ":"at+jwt"}""")}.{TestToken.Encode(claims)}";
        byte[] signature = key.SignData(Encoding.ASCII.GetBytes(content), HashAlgorithmName.SHA384);

        return validator.CheckAsync($"{content}.{TestKeys.Encode(signature)}", TestContext.Current.CancellationToken);
    }

    /// <summary>Adds members after the good claims.</summary>
    private static string With(string members) => $"{s_claims[..^1]},{members}}}";

    /// <summary>Gives a time claim another value, or adds it when the good claims do not have it.</summary>
    private static string WithTime(string claim, string value)
    {
        string old = $"\"{claim}\":{(claim == "exp" ? s_now + 600 : s_now)}";
        string changed = $"\"{claim}\":{value}";

        return s_claims.Contains(old, StringComparison.Ordinal)
            ? s_claims.Replace(old, changed, StringComparison.Ordinal)
            : With(changed);
    }
}
