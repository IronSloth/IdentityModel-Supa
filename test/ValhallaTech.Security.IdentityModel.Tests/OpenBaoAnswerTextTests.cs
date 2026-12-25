using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>More tests of <see cref="OpenBaoAnswer"/>, for text that is almost right.</summary>
public class OpenBaoAnswerTextTests
{
    /// <summary>JSON text for half of a surrogate pair, which is not text.</summary>
    private const string HalfPair = "\"\\ud800\"";

    /// <summary>Answers to a request for a key that give no usable key.</summary>
    private static readonly Dictionary<string, Func<string>> s_wrongKeys = new()
    {
        ["a version that is there in two spellings"] = () =>
        {
            JsonObject answer = GoodKey();
            JsonNode keys = answer["data"]!["keys"]!; // The helper always writes both.
            keys["01"] = keys["1"]!.DeepClone();
            return answer.ToJsonString();
        },
        ["a type with half of a surrogate pair"] = () => GoodKey().ToJsonString()
            .Replace("\"type\":\"ecdsa-p384\"", $"\"type\":{HalfPair}", StringComparison.Ordinal),
        ["a point that is not on the curve"] = () => KeyWith(NewPemOffTheCurve()),
        ["a private key after the public one"] = () =>
        {
            using ECDsa key = TestKeys.NewP384();
            return KeyWith($"{key.ExportSubjectPublicKeyInfoPem()}\n{key.ExportPkcs8PrivateKeyPem()}");
        },
    };

    /// <summary>One row for each answer without a usable key.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>Such an answer gives no key and no exception, on every platform.</summary>
    [Theory(DisplayName = "OpenBaoAnswer text: takes no key from")]
    [MemberData(nameof(WrongKeys))]
    public void Should_GiveNoKey_When_TheTextIsAlmostRight(string name)
    {
        string good = GoodKey().ToJsonString();
        string wrong = s_wrongKeys[name]();
        OpenBaoAnswer.TryReadKey(good, out _, out _).Should().BeTrue();
        wrong.Should().NotBe(good);

        bool isRead = OpenBaoAnswer.TryReadKey(wrong, out OpenBaoKeyDetails? key, out string? error);

        isRead.Should().BeFalse();
        key.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>
    /// The last letter of this signature stands for 4 bits that no byte holds. OpenBao writes them as 0, and only that
    /// spelling counts.
    /// </summary>
    [Fact(DisplayName = "OpenBaoAnswer text: takes a signature in its one spelling only")]
    public void Should_GiveNoSignature_When_TheLastLetterIsAnotherOne()
    {
        string right = OpenBaoAnswers.SignatureText(1, new byte[4627]);
        right.Should().EndWith("A");

        TryRead(right).Should().BeTrue();
        TryRead($"{right[..^1]}B").Should().BeFalse();

        static bool TryRead(string signature) => OpenBaoAnswer.TryReadSignature(
            OpenBaoAnswers.Signature(signature).ToJsonString(),
            SigningAlgorithms.MLDsa87,
            1,
            out _,
            out _);
    }

    private static JsonObject GoodKey() =>
        OpenBaoAnswers.Key("ecdsa-p384", 1, (1, OpenBaoAnswers.NewPublicKey(SigningAlgorithms.ES384)));

    private static string KeyWith(string publicKey) =>
        OpenBaoAnswers.Key("ecdsa-p384", 1, (1, publicKey)).ToJsonString();

    /// <summary>Changes the last byte of a good key, which is the end of its y coordinate.</summary>
    private static string NewPemOffTheCurve()
    {
        using ECDsa key = TestKeys.NewP384();
        byte[] bytes = key.ExportSubjectPublicKeyInfo();
        bytes[^1] ^= 1;

        return PemEncoding.WriteString("PUBLIC KEY", bytes);
    }
}
