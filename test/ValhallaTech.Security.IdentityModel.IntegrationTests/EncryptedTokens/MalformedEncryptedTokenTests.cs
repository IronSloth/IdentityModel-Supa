using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-13: JSON form and malformed input are refused, for encrypted tokens.</summary>
[Trait("AC", "AC-13")]
public class MalformedEncryptedTokenTests
{
    /// <summary>Makes each input from the good encrypted token.</summary>
    private static readonly Dictionary<string, Func<string, string>> s_jsonFormRows = new()
    {
        ["refuses the flattened JSON form of the encrypted token"] = token =>
        {
            string[] parts = token.Split('.');

            return new JsonObject
            {
                ["protected"] = parts[0],
                ["encrypted_key"] = parts[1],
                ["iv"] = parts[2],
                ["ciphertext"] = parts[3],
                ["tag"] = parts[4],
            }.ToJsonString();
        },
        ["refuses the general JSON form of the encrypted token"] = token =>
        {
            string[] parts = token.Split('.');

            return new JsonObject
            {
                ["protected"] = parts[0],
                ["recipients"] = new JsonArray(new JsonObject { ["encrypted_key"] = parts[1] }),
                ["iv"] = parts[2],
                ["ciphertext"] = parts[3],
                ["tag"] = parts[4],
            }.ToJsonString();
        },
    };

    /// <summary>Makes each input from the good encrypted token.</summary>
    private static readonly Dictionary<string, Func<string, string>> s_rows = new()
    {
        ["refuses the encrypted token without its tag part"] = token => token[..token.LastIndexOf('.')],
        ["refuses the encrypted token with a sixth part"] = token => $"{token}.e30",
        ["refuses the encrypted token with its header cut off halfway"] = token => CutPart(token, 0),
        ["refuses the encrypted token with its encrypted key cut off halfway"] = token => CutPart(token, 1),
        ["refuses the encrypted token with its IV cut off halfway"] = token => CutPart(token, 2),
        ["refuses the encrypted token with its ciphertext cut off halfway"] = token => CutPart(token, 3),
        ["refuses the encrypted token with its tag cut off halfway"] = token => CutPart(token, 4),
        ["refuses the encrypted token with a trailing equals sign"] = token => $"{token}=",
        ["refuses the encrypted token with a space inside"] = token => token.Insert(token.Length - 8, " "),
        ["refuses the encrypted token with a line break inside"] = token => token.Insert(token.Length - 8, "\n"),
    };

    /// <summary>One case per JSON form and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> JsonFormRows =>
        TestRows.ForBothRoutes("AC-13 T-14", s_jsonFormRows.Keys);

    /// <summary>One case per malformed input and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-13", s_rows.Keys);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> RepeatedNameRows =>
        TestRows.ForBothRoutes("AC-13", ["refuses an encrypted token whose header names alg twice"]);

    /// <summary>A good encrypted token in one of the JSON forms is refused.</summary>
    [Theory]
    [MemberData(nameof(JsonFormRows))]
    public Task Should_RefuseTheToken_When_ItIsInJsonForm(string row, Route route) =>
        CheckAsync(scenario => s_jsonFormRows[row](scenario.GoodEncryptedToken()), row, route);

    /// <summary>A damaged encrypted token is refused, without a server error or an exception.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public Task Should_RefuseTheInput_When_ItIsMalformed(string row, Route route) =>
        CheckAsync(scenario => s_rows[row](scenario.GoodEncryptedToken()), row, route);

    /// <summary>A header with one name twice is refused, though the token is right in every other way.</summary>
    [Theory]
    [MemberData(nameof(RepeatedNameRows))]
    public Task Should_RefuseTheToken_When_ItsHeaderRepeatsAName(string row, Route route) =>
        CheckAsync(
            scenario => new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
            {
                WriteHeader = header => header.ToJsonString().Insert(1, $"\"alg\":\"{TestEnvelope.HouseAlgorithm}\","),
            }.Seal(scenario.GoodToken()),
            row,
            route);

    private static async Task CheckAsync(Func<EncryptedScenario, string> makeInput, string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);

        await checker.ShouldRefuseAsync(makeInput(scenario), row);
    }

    private static string CutPart(string token, int index)
    {
        string[] parts = token.Split('.');
        parts[index] = parts[index][..(parts[index].Length / 2)];

        return string.Join('.', parts);
    }
}
