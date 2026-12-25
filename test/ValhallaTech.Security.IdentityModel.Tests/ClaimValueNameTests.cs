using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the names inside a claim's value when a token is made. No JSON object in it may have a name twice. Each refusal
/// test first makes a token from the same value with every name once.
/// </summary>
public class ClaimValueNameTests
{
    private const string Claim = "details";

    /// <summary>Values with a name twice in one object, and the same values with that name once.</summary>
    private static readonly Dictionary<string, (object Repeated, object Once)> s_repeated = new()
    {
        ["an object"] = (Json("""{"a":1,"a":2}"""), Json("""{"a":1}""")),
        ["an object with the same value twice"] = (Json("""{"a":1,"a":1}"""), Json("""{"a":1}""")),
        ["an object inside a list"] = (Json("""[1,{"a":1,"a":2}]"""), Json("""[1,{"a":1}]""")),
        ["an object three objects down"] =
            (Json("""{"x":{"y":{"z":{"a":1,"a":2}}}}"""), Json("""{"x":{"y":{"z":{"a":1}}}}""")),
        ["an object that has it once with an escape"] = (Json("""{"a":1,"\u0061":2}"""), Json("""{"a":1}""")),
        ["an object given as a JSON node"] = (Node("""{"a":1,"a":2}"""), Node("""{"a":1}""")),
    };

    /// <summary>Values that are written as they are, and the JSON that the token then holds.</summary>
    private static readonly Dictionary<string, (object Value, string Expected)> s_allowed = new()
    {
        ["the same name in two objects of a list"] = (Json("""[{"a":1},{"a":2}]"""), """[{"a":1},{"a":2}]"""),
        ["the same name in an object and the object around it"] = (Json("""{"a":{"a":1}}"""), """{"a":{"a":1}}"""),
        ["names that differ only in letter case"] = (Json("""{"a":1,"A":2}"""), """{"a":1,"A":2}"""),
        ["text"] = ("a", "\"a\""),
        ["a whole number"] = (42, "42"),
        ["a number with a fraction"] = (1.5, "1.5"),
        ["a list of text"] = (new[] { "a", "a" }, """["a","a"]"""),
        ["a dictionary"] = (new Dictionary<string, object> { ["a"] = 1, ["b"] = "c" }, """{"a":1,"b":"c"}"""),
    };

    /// <summary>One row for each value with a name twice in one object.</summary>
    public static IEnumerable<TheoryDataRow<string>> RepeatedRows => TestRows.Named(s_repeated.Keys);

    /// <summary>One row for each value that is allowed.</summary>
    public static IEnumerable<TheoryDataRow<string>> AllowedRows => TestRows.Named(s_allowed.Keys);

    /// <summary>A name twice in one object is an error that names the claim, at any depth.</summary>
    [Theory(DisplayName = "TokenCreator: names a claim that has a name twice in")]
    [MemberData(nameof(RepeatedRows))]
    public async Task Should_NameClaim_When_ValueRepeatsAName(string name)
    {
        (object repeated, object once) = s_repeated[name];
        (await MakeClaimAsync(once)).Should().NotBeNull("the same value with every name once is allowed");

        Func<Task> act = () => MakeClaimAsync(repeated);

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().MatchRegex($@"\b{Claim}\b");
    }

    /// <summary>A value in which no object repeats a name is written unchanged.</summary>
    [Theory(DisplayName = "TokenCreator: writes a claim with")]
    [MemberData(nameof(AllowedRows))]
    public async Task Should_WriteClaim_When_NoObjectRepeatsAName(string name)
    {
        (object value, string expected) = s_allowed[name];

        JsonNode? claim = await MakeClaimAsync(value);

        claim?.ToJsonString().Should().Be(expected);
    }

    /// <summary>A name that is no text cannot be compared or written, and the error still names the claim.</summary>
    [Fact(DisplayName = "TokenCreator: names a claim with half of a surrogate pair in a name")]
    public async Task Should_NameClaim_When_NameInValueIsNoText()
    {
        Func<Task> act = () => MakeClaimAsync(Json("""{"\uD800":1,"b":2}"""));

        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message.Should().MatchRegex($@"\b{Claim}\b");
    }

    private static JsonElement Json(string text) => JsonElement.Parse(text);

    private static JsonNode Node(string text) => JsonNode.Parse(text)!;

    private static async Task<JsonNode?> MakeClaimAsync(object value)
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key });
        var description = new TokenDescription { Audience = TestToken.Audience };
        description.Claims[Claim] = value;

        return TestToken.ReadClaims(
            await creator.CreateSignedAsync(description, TestContext.Current.CancellationToken))[Claim];
    }
}
