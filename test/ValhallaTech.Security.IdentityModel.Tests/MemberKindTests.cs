using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests header fields and claims that should be text and are another kind of JSON value. Each token is signed with the
/// right key, so only that one member decides. The check always gives a result and never an exception.
/// </summary>
public class MemberKindTests
{
    /// <summary>Members without which no token counts.</summary>
    private static readonly string[] s_required = ["alg", "kid", "typ", "iss", "aud"];

    /// <summary>Members that a token does not need.</summary>
    private static readonly string[] s_optional = ["cty", "x5t", "sub", "jti", "azp", "actort"];

    private static readonly string[] s_headerFields = ["alg", "kid", "typ", "cty", "x5t"];

    /// <summary>The JSON text of each kind of value.</summary>
    private static readonly Dictionary<string, string> s_kinds = new()
    {
        ["null"] = "null",
        ["a number"] = "7",
        ["true"] = "true",
        ["an object"] = """{"a":"b"}""",
        ["an empty list"] = "[]",
        ["a list with null"] = "[null]",
        ["a list with a number"] = "[7]",
        ["a list with an object"] = """[{"a":"b"}]""",
    };

    /// <summary>One row for each required member and kind.</summary>
    public static IEnumerable<TheoryDataRow<string, string>> RequiredMembers => MakeRows(s_required);

    /// <summary>One row for each optional member and kind.</summary>
    public static IEnumerable<TheoryDataRow<string, string>> OptionalMembers => MakeRows(s_optional);

    /// <summary>A required member that is null or no text counts as missing.</summary>
    [Theory(DisplayName = "TokenValidator: refuses a token with")]
    [MemberData(nameof(RequiredMembers))]
    public async Task Should_RefuseToken_When_RequiredMemberIsNoText(string member, string kind)
    {
        TokenCheckResult result = await CheckAsync(member, kind);

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
        result.Error.Should().NotBeNullOrWhiteSpace();
        result.IssuerUnavailable.Should().BeFalse();
    }

    /// <summary>An optional member that is null or no text gives a result too, and the result is complete.</summary>
    [Theory(DisplayName = "TokenValidator: gives a result for a token with")]
    [MemberData(nameof(OptionalMembers))]
    public async Task Should_GiveAResult_When_OptionalMemberIsNoText(string member, string kind)
    {
        TokenCheckResult result = await CheckAsync(member, kind);

        (result.Identity is not null).Should().Be(result.IsValid);
        (result.Error is null).Should().Be(result.IsValid);
    }

    private static IEnumerable<TheoryDataRow<string, string>> MakeRows(string[] members) =>
        from member in members
        from kind in s_kinds.Keys
        select new TheoryDataRow<string, string>(member, kind) { Label = $"{member} that is {kind}" };

    /// <summary>Accepts the good token first, and then checks the same token with one other member.</summary>
    private static async Task<TokenCheckResult> CheckAsync(string member, string kind)
    {
        using ECDsa key = TestKeys.NewP384();
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                IssuerKeys = { TestKeys.Public(key, "k1", SigningAlgorithms.ES384).ToJsonWebKey() },
            },
            new TestClock(TestClock.s_noon));
        long now = TestClock.s_noon.ToUnixTimeSeconds();
        var header = new JsonObject { ["alg"] = "ES384", ["kid"] = "k1", ["typ"] = "at+jwt" };
        var claims = new JsonObject
        {
            ["iss"] = TestToken.Issuer,
            ["aud"] = TestToken.Audience,
            ["sub"] = "user-1",
            ["iat"] = now,
            ["exp"] = now + 600,
        };
        TokenCheckResult control = await validator.CheckAsync(Sign(key, header, claims), TestContext.Current.CancellationToken);
        control.IsValid.Should().BeTrue("the token without the change is accepted ({0})", control.Error);

        JsonObject target = s_headerFields.Contains(member) ? header : claims;
        target[member] = JsonNode.Parse(s_kinds[kind]);

        return await validator.CheckAsync(Sign(key, header, claims), TestContext.Current.CancellationToken);
    }

    private static string Sign(ECDsa key, JsonObject header, JsonObject claims)
    {
        string content = $"{TestToken.Encode(header.ToJsonString())}.{TestToken.Encode(claims.ToJsonString())}";
        return $"{content}.{TestKeys.Encode(key.SignData(Encoding.ASCII.GetBytes(content), HashAlgorithmName.SHA384))}";
    }
}
