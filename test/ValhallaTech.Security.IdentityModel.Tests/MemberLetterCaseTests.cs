using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests published keys in which two member names differ only in letter case.</summary>
public class MemberLetterCaseTests
{
    private static readonly HashSet<string> s_algorithms = [SigningAlgorithms.ES384];

    /// <summary>Keys that are left out.</summary>
    private static readonly Dictionary<string, Func<JsonObject>> s_leftOut = new()
    {
        ["d and D as null"] = () => NewPrivate().With("D", null),
        ["D and d as null"] = () => TestKeys.NewPublic("k2").With("D", "AA").With("d", null),
        ["key_ops for sign and KEY_OPS for verify"] = () => TestKeys.NewPublic("k2")
            .With("key_ops", new JsonArray("sign"))
            .With("KEY_OPS", new JsonArray("verify")),
        ["use for enc and USE for sig"] = () => TestKeys.NewPublic("k2").With("use", "enc").With("USE", "sig"),
    };

    /// <summary>Public keys that count.</summary>
    private static readonly Dictionary<string, Func<JsonObject>> s_counts = new()
    {
        ["an unknown member"] = () => TestKeys.NewPublic("k2").With("note", "any text"),
        ["d as null and an empty oth"] = () => TestKeys.NewPublic("k2").With("d", null).With("oth", new JsonArray()),
    };

    /// <summary>One row for each key that is left out.</summary>
    public static IEnumerable<TheoryDataRow<string>> LeftOutRows => TestRows.Named(s_leftOut.Keys);

    /// <summary>One row for each key that counts.</summary>
    public static IEnumerable<TheoryDataRow<string>> CountingRows => TestRows.Named(s_counts.Keys);

    /// <summary>Such a key does not say one thing. The other keys of the set still count.</summary>
    [Theory(DisplayName = "JwkReader: leaves out a published key with")]
    [MemberData(nameof(LeftOutRows))]
    public void Should_LeaveOutKey_When_TwoNamesDifferOnlyInLetterCase(string row) =>
        ReadKeyIds(s_leftOut[row]()).Should().Equal("k1");

    /// <summary>A member without a value is no private part.</summary>
    [Theory(DisplayName = "JwkReader: reads a published key with")]
    [MemberData(nameof(CountingRows))]
    public void Should_ReadKey_When_ItIsPublic(string row) =>
        ReadKeyIds(s_counts[row]()).Should().BeEquivalentTo("k1", "k2");

    private static IEnumerable<string> ReadKeyIds(JsonObject key)
    {
        string keySet = new JsonObject { ["keys"] = new JsonArray(TestKeys.NewPublic("k1"), key) }.ToJsonString();

        JwkReader.TryReadPublished(keySet, s_algorithms, out IReadOnlyDictionary<string, IssuerKey> keys).Should().BeTrue();

        return keys.Keys;
    }

    private static JsonObject NewPrivate()
    {
        using ECDsa key = TestKeys.NewP384();

        return TestKeys.Private(key, "k2", SigningAlgorithms.ES384);
    }
}
