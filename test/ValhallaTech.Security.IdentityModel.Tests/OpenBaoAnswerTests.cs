using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="OpenBaoAnswer"/>.</summary>
public class OpenBaoAnswerTests
{
    /// <summary>The version that the tests ask to sign.</summary>
    private const int Version = 2;

    /// <summary>Answers to a request for a key that give no usable key.</summary>
    private static readonly Dictionary<string, Func<string>> s_wrongKeys = new()
    {
        ["a P-256 key"] = () => KeyWith("ecdsa-p256", OpenBaoAnswers.NewPem(ECCurve.NamedCurves.nistP256)),
        ["an Ed25519 key"] = () => KeyWith("ed25519", OpenBaoAnswers.RandomBase64(32)),
        ["an RSA-3072 key"] = () => KeyWith("rsa-3072", NewRsaPem()),
        ["an ML-DSA-44 key"] = () => KeyWith("mldsa-44", OpenBaoAnswers.RandomBase64(1312)),
        ["a key for encryption"] = () => KeyWith(data =>
        {
            data["type"] = "aes256-gcm96";
            data["keys"] = new JsonObject { ["1"] = 1_766_650_000 };
        }),
        ["a P-256 key in place of a P-384 key"] =
            () => KeyWith("ecdsa-p384", OpenBaoAnswers.NewPem(ECCurve.NamedCurves.nistP256)),
        ["a P-521 key in place of a P-384 key"] =
            () => KeyWith("ecdsa-p384", OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES512)),
        ["a P-384 key in place of a P-521 key"] =
            () => KeyWith("ecdsa-p521", OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES384)),
        ["an ML-DSA-87 key in place of an ML-DSA-65 key"] =
            () => KeyWith("mldsa-65", OpenBaoAnswers.NewPublicKey(SigningAlgorithms.MLDsa87)),
        ["an ML-DSA-65 key in place of an ML-DSA-87 key"] =
            () => KeyWith("mldsa-87", OpenBaoAnswers.NewPublicKey(SigningAlgorithms.MLDsa65)),
        ["an ML-DSA-65 key that is not base64"] = () => KeyWith("mldsa-65", new string('*', 2604)),
        ["a private key in place of the public one"] = () => KeyWith("ecdsa-p384", NewPrivatePem()),
        ["a public key that is not PEM"] = () => KeyWith("ecdsa-p384", "no key"),
        ["an older version of another kind"] = () => OpenBaoAnswers.Key(
            "ecdsa-p384",
            2,
            (1, OpenBaoAnswers.NewPem(ECCurve.NamedCurves.nistP256)),
            (2, OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES384))).ToJsonString(),
        ["a public key that is null"] = () => KeyWith(data => data["keys"]!["1"]!["public_key"] = null),
        ["a public key that is a number"] = () => KeyWith(data => data["keys"]!["1"]!["public_key"] = 7),
        ["a version that is null"] = () => KeyWith(data => data["keys"]!["1"] = null),
        ["a version that is not a number"] = () => KeyWith(data => data["keys"]!["one"] = data["keys"]!["1"]!.DeepClone()),
        ["no versions"] = () => KeyWith(data => data["keys"] = new JsonObject()),
        ["versions that are null"] = () => KeyWith(data => data["keys"] = null),
        ["versions that are a list"] = () => KeyWith(data => data["keys"] = new JsonArray(1)),
        ["a latest version that is not there"] = () => KeyWith(data => data["latest_version"] = 2),
        ["a latest version that is null"] = () => KeyWith(data => data["latest_version"] = null),
        ["a latest version that is text"] = () => KeyWith(data => data["latest_version"] = "1"),
        ["a latest version that is no whole number"] = () => KeyWith(data => data["latest_version"] = 1.5),
        ["no latest version"] = () => KeyWith(data => data.Remove("latest_version")),
        ["a type that is null"] = () => KeyWith(data => data["type"] = null),
        ["a type that is a number"] = () => KeyWith(data => data["type"] = 384),
        ["no type"] = () => KeyWith(data => data.Remove("type")),
        ["a member name that comes twice"] = () => GoodKey().Replace(
            "\"type\":",
            "\"type\":\"ecdsa-p521\",\"type\":",
            StringComparison.Ordinal),
        ["no data"] = () => "{}",
        ["data that is null"] = () => """{"data":null}""",
        ["data that is a list"] = () => """{"data":[]}""",
        ["a list"] = () => "[]",
        ["null"] = () => "null",
        ["empty text"] = () => string.Empty,
        ["text that is not JSON"] = () => "<html></html>",
    };

    /// <summary>
    /// Signature members that are wrong, each with the algorithm of the key. The right one has version
    /// <see cref="Version"/>.
    /// </summary>
    private static readonly Dictionary<string, (string Algorithm, Func<JsonNode?> Signature)> s_wrongSignatures = new()
    {
        ["one byte too few for ES384"] = (SigningAlgorithms.ES384, () => TextOf(95)),
        ["one byte too many for ES384"] = (SigningAlgorithms.ES384, () => TextOf(97)),
        ["the length of ES384 for ES512"] = (SigningAlgorithms.ES512, () => TextOf(96)),
        ["the length of ES512 for ES384"] = (SigningAlgorithms.ES384, () => TextOf(132)),
        ["the length of ML-DSA-87 for ML-DSA-65"] = (SigningAlgorithms.MLDsa65, () => TextOf(4627)),
        ["the length of ML-DSA-65 for ML-DSA-87"] = (SigningAlgorithms.MLDsa87, () => TextOf(3309)),
        ["a signature of no bytes"] = (SigningAlgorithms.ES384, () => TextOf(0)),
        ["another version"] = (SigningAlgorithms.ES384, () => TextOf(96, version: 1)),
        ["a version that starts with the right digit"] = (SigningAlgorithms.ES384, () => TextOf(96, version: 21)),
        ["no version"] = (SigningAlgorithms.ES384, () => $"vault:{TestKeys.Encode(Bytes(96))}"),
        ["no prefix"] = (SigningAlgorithms.ES384, () => TestKeys.Encode(Bytes(96))),
        ["another prefix"] = (SigningAlgorithms.ES384, () => $"other:v{Version}:{TestKeys.Encode(Bytes(96))}"),
        ["one part too many"] = (SigningAlgorithms.ES384, () => $"{TextOf(96)}:more"),
        ["the letters of standard base64"] =
            (SigningAlgorithms.ES384, () => $"vault:v{Version}:{Convert.ToBase64String(Bytes(96))}"),
        ["padding at the end"] = (SigningAlgorithms.MLDsa87, () => $"{TextOf(4627)}=="),
        ["a line break in it"] = (SigningAlgorithms.ES384, () => TextOf(96).Insert(40, "\n")),
        ["a signature that is null"] = (SigningAlgorithms.ES384, () => null),
        ["a signature that is a number"] = (SigningAlgorithms.ES384, () => 7),
        ["a signature that is a list"] = (SigningAlgorithms.ES384, () => new JsonArray(TextOf(96))),
    };

    /// <summary>Answers to a request for a signature that hold no signature member at all.</summary>
    private static readonly Dictionary<string, string> s_noSignature = new()
    {
        ["no signature"] = """{"data":{"key_version":2}}""",
        ["no data"] = "{}",
        ["data that is null"] = """{"data":null}""",
        ["a list"] = "[]",
        ["null"] = "null",
        ["empty text"] = string.Empty,
        ["text that is not JSON"] = "<html></html>",
    };

    /// <summary>One row for each house algorithm.</summary>
    public static IEnumerable<TheoryDataRow<string>> Algorithms => TestRows.Named(OpenBaoAnswers.s_kinds.Keys);

    /// <summary>One row for each answer without a usable key.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>One row for each wrong signature.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongSignatures => TestRows.Named(s_wrongSignatures.Keys);

    /// <summary>One row for each answer without a signature.</summary>
    public static IEnumerable<TheoryDataRow<string>> NoSignature => TestRows.Named(s_noSignature.Keys);

    /// <summary>
    /// A key of each house kind is read with every version that OpenBao gave. Version 1 is gone here. Each version has its
    /// thumbprint as its ID.
    /// </summary>
    [Theory(DisplayName = "OpenBaoAnswer: reads a key for")]
    [MemberData(nameof(Algorithms))]
    public void Should_ReadEveryVersion_When_TheKeyIsOfAHouseKind(string algorithm)
    {
        string second = OpenBaoAnswers.NewPublicKey(algorithm);
        string third = OpenBaoAnswers.NewPublicKey(algorithm);
        string answer = OpenBaoAnswers.Key(OpenBaoAnswers.s_kinds[algorithm].Type, 3, (2, second), (3, third)).ToJsonString();

        bool isRead = OpenBaoAnswer.TryReadKey(answer, out OpenBaoKeyDetails? key, out string? error);

        isRead.Should().BeTrue("the key is right (error: {0})", error);
        error.Should().BeNull();
        key.Should().NotBeNull();
        key.Algorithm.Should().Be(algorithm);
        key.LatestVersion.Should().Be(3);
        key.PublicKeys.Keys.Should().BeEquivalentTo([2, 3]);
        ShouldBePublicKey(key.PublicKeys[2], algorithm, second);
        ShouldBePublicKey(key.PublicKeys[3], algorithm, third);
    }

    /// <summary>Any other answer gives no key, and the error says what is wrong. Nothing is thrown.</summary>
    [Theory(DisplayName = "OpenBaoAnswer: takes no key from")]
    [MemberData(nameof(WrongKeys))]
    public void Should_GiveNoKey_When_TheAnswerHoldsNoUsableOne(string name)
    {
        OpenBaoAnswer.TryReadKey(GoodKey(), out _, out _).Should().BeTrue("the same answer in its right form gives a key");

        bool isRead = OpenBaoAnswer.TryReadKey(s_wrongKeys[name](), out OpenBaoKeyDetails? key, out string? error);

        isRead.Should().BeFalse();
        key.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>A signature of the right form, version and length is given as bytes.</summary>
    [Theory(DisplayName = "OpenBaoAnswer: reads a signature of")]
    [MemberData(nameof(Algorithms))]
    public void Should_GiveTheBytes_When_TheSignatureIsRight(string algorithm)
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(OpenBaoAnswers.s_kinds[algorithm].SignatureLength);
        string answer = OpenBaoAnswers.Signature(OpenBaoAnswers.SignatureText(Version, bytes)).ToJsonString();

        bool isRead = OpenBaoAnswer.TryReadSignature(answer, algorithm, Version, out byte[]? signature, out string? error);

        isRead.Should().BeTrue("the signature is right (error: {0})", error);
        signature.Should().Equal(bytes);
        error.Should().BeNull();
    }

    /// <summary>A signature of another form, version or length is not used, and the error does not repeat it.</summary>
    [Theory(DisplayName = "OpenBaoAnswer: takes no signature with")]
    [MemberData(nameof(WrongSignatures))]
    public void Should_GiveNoSignature_When_ItHasAnotherFormVersionOrLength(string name)
    {
        (string algorithm, Func<JsonNode?> newSignature) = s_wrongSignatures[name];
        ShouldTakeTheRightSignature(algorithm);
        JsonNode? wrong = newSignature();

        bool isRead = OpenBaoAnswer.TryReadSignature(
            OpenBaoAnswers.Signature(wrong).ToJsonString(),
            algorithm,
            Version,
            out byte[]? signature,
            out string? error);

        isRead.Should().BeFalse();
        signature.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
        if (wrong is JsonValue value && value.TryGetValue(out string? text))
        {
            error.Should().NotContain(text);
        }
    }

    /// <summary>An answer without a signature is not used either. Nothing is thrown.</summary>
    [Theory(DisplayName = "OpenBaoAnswer: takes no signature from")]
    [MemberData(nameof(NoSignature))]
    public void Should_GiveNoSignature_When_TheAnswerHoldsNone(string name)
    {
        ShouldTakeTheRightSignature(SigningAlgorithms.ES384);

        bool isRead = OpenBaoAnswer.TryReadSignature(
            s_noSignature[name],
            SigningAlgorithms.ES384,
            Version,
            out byte[]? signature,
            out string? error);

        isRead.Should().BeFalse();
        signature.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    private static void ShouldTakeTheRightSignature(string algorithm) =>
        OpenBaoAnswer.TryReadSignature(
            OpenBaoAnswers.Signature(TextOf(OpenBaoAnswers.s_kinds[algorithm].SignatureLength)).ToJsonString(),
            algorithm,
            Version,
            out _,
            out _).Should().BeTrue("the same signature in its right form is taken");

    /// <summary>Asserts every member of the JWK that the library makes from OpenBao's public key.</summary>
    private static void ShouldBePublicKey(JsonWebKey jwk, string algorithm, string publicKey)
    {
        string thumbprintInput;
        if (algorithm is SigningAlgorithms.ES384 or SigningAlgorithms.ES512)
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(publicKey);
            JsonObject expected = TestKeys.Public(key, keyId: null, algorithm);
            jwk.Kty.Should().Be("EC");
            jwk.Crv.Should().Be((string?)expected["crv"]);
            jwk.X.Should().Be((string?)expected["x"]);
            jwk.Y.Should().Be((string?)expected["y"]);
            thumbprintInput = $$"""{"crv":"{{jwk.Crv}}","kty":"EC","x":"{{jwk.X}}","y":"{{jwk.Y}}"}""";
        }
        else
        {
            jwk.Kty.Should().Be("AKP");
            jwk.Pub.Should().Be(TestKeys.Encode(Convert.FromBase64String(publicKey)));
            thumbprintInput = $$"""{"alg":"{{algorithm}}","kty":"AKP","pub":"{{jwk.Pub}}"}""";
        }

        jwk.Kid.Should().Be(TestKeys.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(thumbprintInput))));
        jwk.Alg.Should().Be(algorithm);
        jwk.Use.Should().Be("sig");
        new[] { jwk.D, jwk.K, jwk.P, jwk.Q, jwk.Priv }.Should().OnlyContain(part => part == null);
    }

    private static string GoodKey() => KeyWith("ecdsa-p384", OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES384));

    private static string KeyWith(string type, string publicKey) => OpenBaoAnswers.Key(type, 1, (1, publicKey)).ToJsonString();

    private static string KeyWith(Action<JsonObject> change)
    {
        JsonObject answer = OpenBaoAnswers.Key("ecdsa-p384", 1, (1, OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES384)));
        change(answer["data"]!.AsObject()); // Every answer that the helper writes has it.

        return answer.ToJsonString();
    }

    /// <summary>Bytes that standard base64 and base64url write with different letters.</summary>
    private static byte[] Bytes(int length) => [.. Enumerable.Repeat((byte)0xFF, length)];

    private static string TextOf(int length, int version = Version) => OpenBaoAnswers.SignatureText(version, Bytes(length));

    private static string NewRsaPem()
    {
        using var key = RSA.Create(3072);
        return key.ExportSubjectPublicKeyInfoPem();
    }

    private static string NewPrivatePem()
    {
        using ECDsa key = TestKeys.NewP384();
        return key.ExportPkcs8PrivateKeyPem();
    }
}
