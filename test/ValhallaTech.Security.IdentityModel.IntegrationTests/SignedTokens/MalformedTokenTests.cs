using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-13: JSON form and malformed input are refused. The rows with an encrypted token are not here.</summary>
[Trait("AC", "AC-13")]
public class MalformedTokenTests
{
    private static readonly Dictionary<string, Func<TokenScenario, string>> s_jsonFormRows = new()
    {
        ["refuses the flattened JSON form"] = scenario =>
        {
            string[] parts = MakeGoodToken(scenario).Split('.');

            return new JsonObject { ["payload"] = parts[1], ["protected"] = parts[0], ["signature"] = parts[2] }
                .ToJsonString();
        },
        ["refuses the general JSON form"] = scenario =>
        {
            string[] parts = MakeGoodToken(scenario).Split('.');
            var signature = new JsonObject { ["protected"] = parts[0], ["signature"] = parts[2] };

            return new JsonObject { ["payload"] = parts[1], ["signatures"] = new JsonArray(signature) }.ToJsonString();
        },
    };

    private static readonly Dictionary<string, Func<TokenScenario, string>> s_rows = new()
    {
        ["refuses empty text"] = _ => string.Empty,
        ["refuses one space"] = _ => " ",
        ["refuses two dots"] = _ => "..",
        ["refuses four dots"] = _ => "....",
        ["refuses 1 part"] = scenario => MakeGoodToken(scenario).Split('.')[0],
        ["refuses 2 parts"] = scenario => MakeGoodToken(scenario)[..^129], // The signature is 128 characters.
        ["refuses 4 parts"] = scenario => $"{MakeGoodToken(scenario)}.e30",
        ["refuses 6 parts"] = scenario => $"{MakeGoodToken(scenario)}.{MakeGoodToken(scenario)}",
        ["refuses a header cut off halfway"] = scenario => CutPart(MakeGoodToken(scenario), 0),
        ["refuses claims cut off halfway"] = scenario => CutPart(MakeGoodToken(scenario), 1),
        ["refuses a signature cut off halfway"] = scenario => CutPart(MakeGoodToken(scenario), 2),
        ["refuses a trailing equals sign"] = scenario => $"{MakeGoodToken(scenario)}=",
        ["refuses a plus sign for a minus sign"] = scenario => ReplaceInSignature(scenario, '-', '+'),
        ["refuses a slash for an underscore"] = scenario => ReplaceInSignature(scenario, '_', '/'),
        ["refuses a space inside"] = scenario => InsertInSignature(MakeGoodToken(scenario), " "),
        ["refuses a line break inside"] = scenario => InsertInSignature(MakeGoodToken(scenario), "\n"),
        ["refuses a header that is not JSON"] = scenario => SignTexts(scenario, "not JSON", null),
        ["refuses a header that is a JSON array"] = scenario => SignTexts(scenario, """["ES384"]""", null),
        ["refuses claims that are not JSON"] = scenario => SignTexts(scenario, null, "not JSON"),
        ["refuses a header that names alg twice"] = scenario =>
            SignTexts(scenario, """{"alg":"ES384","alg":"ES384","kid":"k1","typ":"at+jwt"}""", null),
        ["refuses 1000000 characters"] = _ => new string('a', 1_000_000),
    };

    /// <summary>One case per JSON form and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> JsonFormRows =>
        TestRows.ForBothRoutes("AC-13 T-14", s_jsonFormRows.Keys);

    /// <summary>One case per malformed input and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-13", s_rows.Keys);

    /// <summary>A good token in one of the JSON forms is refused.</summary>
    [Theory]
    [MemberData(nameof(JsonFormRows))]
    public Task Should_RefuseTheToken_When_ItIsInJsonForm(string row, Route route) =>
        CheckAsync(s_jsonFormRows[row], row, route);

    /// <summary>Malformed input is refused like any other bad token, without a server error or an exception.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public Task Should_RefuseTheInput_When_ItIsMalformed(string row, Route route) => CheckAsync(s_rows[row], row, route);

    private static async Task CheckAsync(Func<TokenScenario, string> makeInput, string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route);

        await checker.ShouldRefuseAsync(makeInput(scenario), row);
    }

    private static string MakeGoodToken(TokenScenario scenario) => scenario.GoodToken().SignedBy(scenario.K1);

    private static string CutPart(string token, int index)
    {
        string[] parts = token.Split('.');
        parts[index] = parts[index][..(parts[index].Length / 2)];

        return string.Join('.', parts);
    }

    private static string InsertInSignature(string token, string text) => token.Insert(token.Length - 64, text);

    /// <summary>
    /// Writes a character of the signature as standard base64 does. A lenient reader would still get the right signature.
    /// </summary>
    private static string ReplaceInSignature(TokenScenario scenario, char original, char replacement)
    {
        // Each signature is new, and most have both characters.
        string token = MakeGoodToken(scenario);
        while (!token[^128..].Contains(original))
        {
            token = MakeGoodToken(scenario);
        }

        return token[..^128] + token[^128..].Replace(original, replacement);
    }

    /// <summary>Signs a token with <c>k1</c>. A null text stands for the good token's own.</summary>
    private static string SignTexts(TokenScenario scenario, string? header, string? claims)
    {
        TestToken good = scenario.GoodToken();

        return TestToken.Write(
            header ?? good.Header.ToJsonString(),
            claims ?? good.Claims.ToJsonString(),
            data => scenario.K1.Sign(data, scenario.K1.Algorithm));
    }
}
