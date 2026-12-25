using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="JwkReader"/>.</summary>
public class JwkReaderTests
{
    private const string RS256 = "RS256";
    private const string PS256 = "PS256";

    /// <summary>The main issuer, without any choice of the app.</summary>
    private static readonly HashSet<string> s_default = [SigningAlgorithms.ES384];

    /// <summary>The main issuer, with every choice of the app.</summary>
    private static readonly HashSet<string> s_house =
        [SigningAlgorithms.ES384, SigningAlgorithms.ES512, SigningAlgorithms.MLDsa65, SigningAlgorithms.MLDsa87];

    /// <summary>An outside provider that the app named with <c>RS256</c>.</summary>
    private static readonly HashSet<string> s_rs256 = [RS256];

    /// <summary>An outside provider that the app named with <c>PS256</c>.</summary>
    private static readonly HashSet<string> s_ps256 = [PS256];

    /// <summary>Keys that count, each with the algorithms that the issuer may use and the one that the key gets.</summary>
    private static readonly Dictionary<string, (Func<JsonObject> Key, HashSet<string> Allowed, string Algorithm)> s_counts = new()
    {
        ["a P-384 key"] = (() => TestKeys.NewPublic("k2"), s_default, SigningAlgorithms.ES384),
        ["a P-384 key without alg"] = (() => NewKey(ECCurve.NamedCurves.nistP384, null), s_house, SigningAlgorithms.ES384),
        ["a P-521 key"] = (() => NewKey(ECCurve.NamedCurves.nistP521, "ES512"), s_house, SigningAlgorithms.ES512),
        ["a P-521 key without alg"] = (() => NewKey(ECCurve.NamedCurves.nistP521, null), s_house, SigningAlgorithms.ES512),
        ["a key without use"] = (() => Without(TestKeys.NewPublic("k2"), "use"), s_default, SigningAlgorithms.ES384),
        ["a key with key_ops for verify"] =
            (() => TestKeys.NewPublic("k2").With("key_ops", new JsonArray("verify")), s_default, SigningAlgorithms.ES384),
        ["an RSA key for an RS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", RS256), s_rs256, RS256),
        ["an RSA key for a PS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", PS256), s_ps256, PS256),
        ["an RSA key without alg for an RS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", null), s_rs256, RS256),
        ["an RSA key without alg for a PS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", null), s_ps256, PS256),
    };

    /// <summary>Keys that do not count, each with the algorithms that the issuer may use.</summary>
    private static readonly Dictionary<string, (Func<JsonObject> Key, HashSet<string> Allowed)> s_doesNotCount = new()
    {
        ["a P-256 key"] = (() => NewKey(ECCurve.NamedCurves.nistP256, "ES256"), s_house),
        ["a P-384 key with the alg of P-521"] = (() => NewKey(ECCurve.NamedCurves.nistP384, "ES512"), s_house),
        ["a P-521 key with the alg of P-384"] = (() => NewKey(ECCurve.NamedCurves.nistP521, "ES384"), s_house),
        ["a P-521 key that the app did not allow"] = (() => NewKey(ECCurve.NamedCurves.nistP521, "ES512"), s_default),
        ["a P-521 key without alg that the app did not allow"] =
            (() => NewKey(ECCurve.NamedCurves.nistP521, null), s_default),
        ["an ML-DSA-65 key that the app did not allow"] =
            (() => TestKeys.Random("AKP", "k2", SigningAlgorithms.MLDsa65, ("pub", 1952)), s_default),
        ["an ML-DSA-65 key of the wrong length"] =
            (() => TestKeys.Random("AKP", "k2", SigningAlgorithms.MLDsa65, ("pub", 1951)), s_house),
        ["an ML-DSA-44 key"] = (() => TestKeys.Random("AKP", "k2", "ML-DSA-44", ("pub", 1312)), s_house),
        ["a key for encryption"] = (() => TestKeys.NewPublic("k2").With("use", "enc"), s_house),
        ["a key with key_ops that leave out verify"] =
            (() => TestKeys.NewPublic("k2").With("key_ops", new JsonArray("sign")), s_house),
        ["a key with its private part"] = (NewPrivateKey, s_house),
        ["a point that is not on the curve"] =
            (() => TestKeys.NewPublic("k2").With("x", SmallCoordinate()).With("y", SmallCoordinate()), s_house),
        ["a symmetric key"] = (() => TestKeys.Random("oct", "k2", "HS256", ("k", 64)), s_house),
        ["a symmetric key with a house alg"] = (() => TestKeys.Random("oct", "k2", "ES384", ("k", 64)), s_house),
        ["an RSA key for the main issuer"] = (() => TestKeys.PublicRsa(3072, "k2", RS256), s_house),
        ["an RSA key without alg for the main issuer"] = (() => TestKeys.PublicRsa(3072, "k2", null), s_house),
        ["an RSA key without alg for the main issuer without choices"] =
            (() => TestKeys.PublicRsa(3072, "k2", null), s_default),
        ["an RSA key of 2048 bits"] = (() => TestKeys.PublicRsa(2048, "k2", RS256), s_rs256),
        ["an RSA key of 2048 bits without alg"] = (() => TestKeys.PublicRsa(2048, "k2", null), s_rs256),
        ["a PS256 key for an RS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", PS256), s_rs256),
        ["an RS384 key for an RS256 provider"] = (() => TestKeys.PublicRsa(3072, "k2", "RS384"), s_rs256),
        ["an RSA key without alg for encryption"] =
            (() => TestKeys.PublicRsa(3072, "k2", null).With("use", "enc"), s_rs256),
        ["an RSA key without alg and with key_ops that leave out verify"] =
            (() => TestKeys.PublicRsa(3072, "k2", null).With("key_ops", new JsonArray("encrypt")), s_rs256),
        ["an RSA key without alg and with its private part"] = (() => TestKeys.PrivateRsa(3072, "k2", null), s_rs256),
        ["a P-384 key for an outside provider"] = (() => TestKeys.NewPublic("k2"), s_rs256),
    };

    /// <summary>
    /// Entries that only a published set can have. A key from the app is an object already, and does not tell empty
    /// <c>key_ops</c> from missing ones.
    /// </summary>
    private static readonly Dictionary<string, Func<JsonNode?>> s_publishedEntries = new()
    {
        ["null"] = () => null,
        ["a number"] = () => 7,
        ["text"] = () => "k2",
        ["an array"] = () => new JsonArray(TestKeys.NewPublic("k2")),
        ["a key with empty key_ops"] = () => TestKeys.NewPublic("k2").With("key_ops", new JsonArray()),
    };

    /// <summary>Entries that make the ID <c>k2</c> repeat when a good key has that ID too.</summary>
    private static readonly Dictionary<string, Func<JsonObject[]>> s_repeats = new()
    {
        ["another good key"] = () => [TestKeys.NewPublic("k2")],
        ["two other good keys"] = () => [TestKeys.NewPublic("k2"), TestKeys.NewPublic("k2")],
        ["an off-list key"] = () => [NewKey(ECCurve.NamedCurves.nistP256, "ES256")],
        ["an RSA key without alg"] = () => [TestKeys.PublicRsa(3072, "k2", null)],
        ["a key for encryption"] = () => [TestKeys.NewPublic("k2").With("use", "enc")],
        ["a key with key_ops that leave out verify"] =
            () => [TestKeys.NewPublic("k2").With("key_ops", new JsonArray("sign"))],
        ["a key with its private part"] = () => [NewPrivateKey()],
        ["an entry of an unknown kind"] = () => [new JsonObject { ["kty"] = "unknown", ["kid"] = "k2" }],
        ["an entry that cannot be read"] = () => [new JsonObject { ["kty"] = 7, ["kid"] = "k2" }],
        ["an entry with only an ID"] = () => [new JsonObject { ["kid"] = "k2" }],
    };

    /// <summary>One row for each key that counts.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeysThatCount => TestRows.Named(s_counts.Keys);

    /// <summary>One row for each key that does not count.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeysThatDoNotCount => TestRows.Named(s_doesNotCount.Keys);

    /// <summary>One row for each entry that only a published set can have.</summary>
    public static IEnumerable<TheoryDataRow<string>> PublishedEntries => TestRows.Named(s_publishedEntries.Keys);

    /// <summary>One row for each case that makes an ID repeat.</summary>
    public static IEnumerable<TheoryDataRow<string>> RepeatingEntries => TestRows.Named(s_repeats.Keys);

    /// <summary>Whether this machine can check the rows for ML-DSA.</summary>
    public static bool IsMLDsaSupported => MLDsa.IsSupported;

    /// <summary>A published key of the right kind counts for its one algorithm.</summary>
    [Theory(DisplayName = "JwkReader: reads from a published set")]
    [MemberData(nameof(KeysThatCount))]
    public void Should_ReadPublishedKey_When_KeyFits(string name)
    {
        (Func<JsonObject> key, HashSet<string> allowed, string algorithm) = s_counts[name];

        bool isKeySet = JwkReader.TryReadPublished(
            KeySet(key()),
            allowed,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Should().ContainKey("k2").WhoseValue.Algorithm.Should().Be(algorithm);
        keys["k2"].KeyId.Should().Be("k2");
        keys["k2"].Key.Should().NotBeNull();
    }

    /// <summary>A key that the app gave counts for its one algorithm.</summary>
    [Theory(DisplayName = "JwkReader: reads from the app")]
    [MemberData(nameof(KeysThatCount))]
    public void Should_ReadGivenKey_When_KeyFits(string name)
    {
        (Func<JsonObject> key, HashSet<string> allowed, string algorithm) = s_counts[name];

        bool isRead = JwkReader.TryReadGiven(
            [key().ToJsonWebKey()],
            allowed,
            out IReadOnlyDictionary<string, IssuerKey> keys,
            out string? error);

        isRead.Should().BeTrue();
        error.Should().BeNull();
        keys.Should().ContainKey("k2").WhoseValue.Algorithm.Should().Be(algorithm);
        keys["k2"].KeyId.Should().Be("k2");
        keys["k2"].Key.Should().NotBeNull();
    }

    /// <summary>An ML-DSA key counts for the algorithm that it names, published or given.</summary>
    [Theory(
        DisplayName = "JwkReader: reads a key for",
        Skip = "This machine does not support ML-DSA.",
        SkipUnless = nameof(IsMLDsaSupported))]
    [InlineData(SigningAlgorithms.MLDsa65, Label = "ML-DSA-65")]
    [InlineData(SigningAlgorithms.MLDsa87, Label = "ML-DSA-87")]
    public void Should_ReadMLDsaKey_When_AppAllowsIt(string algorithm)
    {
        using var key = MLDsa.GenerateKey(
            algorithm == SigningAlgorithms.MLDsa65 ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa87);
        JsonObject jwk = TestKeys.Random("AKP", "k2", algorithm).With("pub", TestKeys.Encode(key.ExportMLDsaPublicKey()));

        bool isKeySet = JwkReader.TryReadPublished(
            KeySet(jwk.DeepClone()),
            s_house,
            out IReadOnlyDictionary<string, IssuerKey> published);
        bool isRead = JwkReader.TryReadGiven(
            [jwk.ToJsonWebKey()],
            s_house,
            out IReadOnlyDictionary<string, IssuerKey> given,
            out _);

        isKeySet.Should().BeTrue();
        isRead.Should().BeTrue();
        published.Should().ContainKey("k2").WhoseValue.Algorithm.Should().Be(algorithm);
        given.Should().ContainKey("k2").WhoseValue.Algorithm.Should().Be(algorithm);
    }

    /// <summary>A published key that does not count is left out, and the key beside it still counts.</summary>
    [Theory(DisplayName = "JwkReader: leaves out of a published set")]
    [MemberData(nameof(KeysThatDoNotCount))]
    public void Should_LeaveOutPublishedKey_When_KeyDoesNotFit(string name)
    {
        (Func<JsonObject> key, HashSet<string> allowed) = s_doesNotCount[name];

        bool isKeySet = JwkReader.TryReadPublished(
            KeySet(key(), GoodKeyFor(allowed)),
            allowed,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Keys.Should().Equal("k1");
    }

    /// <summary>An entry that is no usable key is left out, and the key after it still counts.</summary>
    [Theory(DisplayName = "JwkReader: leaves out of a published set the entry")]
    [MemberData(nameof(PublishedEntries))]
    public void Should_LeaveOutPublishedEntry_When_ItIsNoUsableKey(string name)
    {
        string keySet = KeySet(s_publishedEntries[name](), TestKeys.NewPublic("k1"));

        bool isKeySet = JwkReader.TryReadPublished(
            keySet,
            s_house,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Keys.Should().Equal("k1");
    }

    /// <summary>A key from the app that does not count is an error that names its ID.</summary>
    [Theory(DisplayName = "JwkReader: refuses from the app")]
    [MemberData(nameof(KeysThatDoNotCount))]
    public void Should_NameKeyId_When_GivenKeyDoesNotFit(string name)
    {
        (Func<JsonObject> key, HashSet<string> allowed) = s_doesNotCount[name];
        var good = GoodKeyFor(allowed).ToJsonWebKey();

        JwkReader.TryReadGiven([good], allowed, out _, out _).Should().BeTrue("the control key fits");
        bool isRead = JwkReader.TryReadGiven(
            [good, key().ToJsonWebKey()],
            allowed,
            out IReadOnlyDictionary<string, IssuerKey> keys,
            out string? error);

        isRead.Should().BeFalse();
        error.Should().Contain("k2");
        keys.Should().BeEmpty();
    }

    /// <summary>Every entry with an ID counts when repeats are looked for, before any key is left out.</summary>
    [Theory(DisplayName = "JwkReader: leaves out every published key with the ID of")]
    [MemberData(nameof(RepeatingEntries))]
    public void Should_LeaveOutEveryKeyWithTheId_When_PublishedIdRepeats(string name)
    {
        string keySet = KeySet([TestKeys.NewPublic("k1"), TestKeys.NewPublic("k2"), .. s_repeats[name]()]);

        bool isKeySet = JwkReader.TryReadPublished(
            keySet,
            s_house,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Keys.Should().Equal("k1");
    }

    /// <summary>IDs that differ only in letter case are different, and a lookup tells them apart.</summary>
    [Fact(DisplayName = "JwkReader: tells published IDs apart by letter case")]
    public void Should_ReadBothPublishedKeys_When_IdsDifferInLetterCase()
    {
        string keySet = KeySet(TestKeys.NewPublic("key"), TestKeys.NewPublic("KEY"));

        bool isKeySet = JwkReader.TryReadPublished(
            keySet,
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Keys.Should().BeEquivalentTo("key", "KEY");
        keys.ContainsKey("Key").Should().BeFalse();
    }

    /// <summary>IDs from the app that differ only in letter case are different too.</summary>
    [Fact(DisplayName = "JwkReader: tells given IDs apart by letter case")]
    public void Should_ReadBothGivenKeys_When_IdsDifferInLetterCase()
    {
        JsonWebKey[] given = [TestKeys.NewPublic("key").ToJsonWebKey(), TestKeys.NewPublic("KEY").ToJsonWebKey()];

        bool isRead = JwkReader.TryReadGiven(
            given,
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> keys,
            out _);

        isRead.Should().BeTrue();
        keys.Keys.Should().BeEquivalentTo("key", "KEY");
        keys.ContainsKey("Key").Should().BeFalse();
    }

    /// <summary>Two keys from the app with one ID are an error that names the ID.</summary>
    [Fact(DisplayName = "JwkReader: refuses two given keys with one ID")]
    public void Should_NameKeyId_When_GivenIdRepeats()
    {
        var first = TestKeys.NewPublic("k2").ToJsonWebKey();
        var second = TestKeys.NewPublic("k2").ToJsonWebKey();

        JwkReader.TryReadGiven([first], s_default, out _, out _).Should().BeTrue("the control key fits");
        bool isRead = JwkReader.TryReadGiven(
            [first, second],
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> keys,
            out string? error);

        isRead.Should().BeFalse();
        error.Should().Contain("k2");
        keys.Should().BeEmpty();
    }

    /// <summary>A key from the app needs an ID, because a token picks its key by ID.</summary>
    [Theory(DisplayName = "JwkReader: refuses a given key with")]
    [InlineData(null, Label = "no ID")]
    [InlineData("", Label = "an empty ID")]
    public void Should_GiveError_When_GivenKeyHasNoId(string? keyId)
    {
        var good = TestKeys.NewPublic("k1").ToJsonWebKey();

        JwkReader.TryReadGiven([good], s_default, out _, out _).Should().BeTrue("the control key fits");
        bool isRead = JwkReader.TryReadGiven(
            [good, TestKeys.NewPublic(keyId).ToJsonWebKey()],
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> keys,
            out string? error);

        isRead.Should().BeFalse();
        error.Should().NotBeNullOrWhiteSpace();
        keys.Should().BeEmpty();
    }

    /// <summary>A set in which no key counts is still a set.</summary>
    [Fact(DisplayName = "JwkReader: reads a set without a key that counts")]
    public void Should_GiveNoKeys_When_NoPublishedKeyCounts()
    {
        bool isEmptySet = JwkReader.TryReadPublished(
            KeySet(),
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> fromEmpty);
        bool isOffListSet = JwkReader.TryReadPublished(
            KeySet(NewKey(ECCurve.NamedCurves.nistP256, "ES256")),
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> fromOffList);

        isEmptySet.Should().BeTrue();
        isOffListSet.Should().BeTrue();
        fromEmpty.Should().BeEmpty();
        fromOffList.Should().BeEmpty();
    }

    /// <summary>Text that is not a key set is told apart from a set without keys.</summary>
    [Theory(DisplayName = "JwkReader: does not take for a key set")]
    [InlineData("", Label = "empty text")]
    [InlineData("<html></html>", Label = "a web page")]
    [InlineData("null", Label = "null")]
    [InlineData("[]", Label = "an array")]
    [InlineData("{}", Label = "an object without keys")]
    [InlineData("""{"keys":{}}""", Label = "keys that are not an array")]
    public void Should_ReturnFalse_When_TextIsNotAKeySet(string text)
    {
        JwkReader.TryReadPublished(KeySet(TestKeys.NewPublic("k1")), s_default, out _)
            .Should().BeTrue("the control text is a key set");

        bool isKeySet = JwkReader.TryReadPublished(
            text,
            s_default,
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeFalse();
        keys.Should().BeEmpty();
    }

    private static JsonObject NewKey(ECCurve curve, string? algorithm) => TestKeys.NewPublic(curve, "k2", algorithm);

    private static JsonObject NewPrivateKey()
    {
        using ECDsa key = TestKeys.NewP384();
        return TestKeys.Private(key, "k2", SigningAlgorithms.ES384);
    }

    private static JsonObject GoodKeyFor(HashSet<string> allowed) =>
        allowed.Contains(RS256) ? TestKeys.PublicRsa(3072, "k1", RS256) : TestKeys.NewPublic("k1");

    private static JsonObject Without(JsonObject jwk, string name)
    {
        jwk.Remove(name);
        return jwk;
    }

    private static string SmallCoordinate()
    {
        byte[] coordinate = new byte[48];
        coordinate[^1] = 1;
        return TestKeys.Encode(coordinate);
    }

    private static string KeySet(params JsonNode?[] keys) => new JsonObject { ["keys"] = new JsonArray(keys) }.ToJsonString();
}
