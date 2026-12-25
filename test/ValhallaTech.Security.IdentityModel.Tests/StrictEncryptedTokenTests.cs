using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests that <see cref="EncryptedTokenReader"/> takes each value in one form only, and what each failure costs.
/// </summary>
public class StrictEncryptedTokenTests
{
    private const string Content = "the text inside";

    /// <summary>The characters of base64url, in the order of their values.</summary>
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// <summary>Changes of the header alone. The key derivation left out <c>apu</c> and <c>apv</c>.</summary>
    private static readonly Dictionary<string, Action<JsonObject>> s_wrongHeaders = new()
    {
        ["an apu that is null"] = header => header["apu"] = null,
        ["an apv that is only white space"] = header => header["apv"] = " ",
        ["an x with white space"] = header => header["epk"]?["x"] = $" {header["epk"]?["x"]}",
        ["a y with white space"] = header => header["epk"]?["y"] = $"{header["epk"]?["y"]}\n",
        ["a private part that is null"] = header => header["epk"]?["d"] = null,
    };

    /// <summary>Text that JSON can write and that is no text, in each member that is read.</summary>
    private static readonly string[] s_members = ["alg", "enc", "cty", "kid", "apu", "apv", "kty", "crv", "x", "y"];

    /// <summary>One row for each wrong header.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongHeaders => TestRows.Named(s_wrongHeaders.Keys);

    /// <summary>One row for each member.</summary>
    public static IEnumerable<TheoryDataRow<string>> Members => TestRows.Named(s_members);

    /// <summary>A changed token is refused, also when the change does not change a byte.</summary>
    [Fact(DisplayName = "EncryptedTokenReader: refuses a tag whose unused bits are not zero")]
    public void Should_RefuseTheToken_When_UnusedBitsAreSet()
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        Open(reader, token).Should().Be(Content, "the token before the change is the control");

        // The last character of a tag of 16 bytes has 4 unused bits, which are zero. The next character sets one of them.
        string? content = Open(reader, token[..^1] + Alphabet[Alphabet.IndexOf(token[^1], StringComparison.Ordinal) + 1]);

        content.Should().BeNull();
    }

    /// <summary>A value in a form that a lenient reader takes is refused.</summary>
    [Theory(DisplayName = "EncryptedTokenReader: refuses")]
    [MemberData(nameof(WrongHeaders))]
    public void Should_RefuseTheToken_When_AValueHasAnotherForm(string name)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        Open(reader, TestEncryption.Seal(key, "enc-1", Content)).Should().Be(Content, "the right header is the control");

        string? content = Open(reader, TestEncryption.Seal(key, "enc-1", Content, s_wrongHeaders[name]));

        content.Should().BeNull();
    }

    /// <summary>Half of a surrogate pair is not text. It gives the normal refusal, and never an exception.</summary>
    [Theory(DisplayName = "EncryptedTokenReader: refuses half of a surrogate pair as")]
    [MemberData(nameof(Members))]
    public void Should_RefuseTheToken_When_AMemberIsNotUnicodeText(string member)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        string[] parts = TestEncryption.Seal(key, "enc-1", Content, header =>
        {
            JsonNode owner = header["epk"]?[member] is null ? header : header["epk"]!; // Every token here has one.
            owner[member] = "HALF";
        }).Split('.');
        string changed = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0]))
            .Replace("HALF", @"\ud800", StringComparison.Ordinal);
        parts[0] = TestToken.Encode(changed);

        string? content = Open(new EncryptedTokenReader([decryptionKey]), string.Join('.', parts));

        content.Should().BeNull();
    }

    /// <summary>
    /// Each failure that comes after the key agreement has the same steps: one key wrap that opens, one that does not, and
    /// one check of the content. Only the last two throw inside .NET, so they can be counted.
    /// </summary>
    [Theory(DisplayName = "EncryptedTokenReader: takes the same steps for")]
    [InlineData(1, -1, Label = "a changed encrypted key")]
    [InlineData(1, 32, Label = "an encrypted key that is too short")]
    [InlineData(1, 48, Label = "an encrypted key that is too long")]
    [InlineData(1, 0, Label = "no encrypted key")]
    [InlineData(3, -1, Label = "a changed ciphertext")]
    [InlineData(4, -1, Label = "a changed tag")]
    public void Should_FailInTwoSteps_When_TheTokenDoesNotOpen(int part, int length)
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        CountFailures(reader, token).Should().Be((Content, 0, 0), "a token that opens needs no failed step");
        string[] parts = token.Split('.');
        parts[part] = length < 0
            ? (parts[part][0] == 'A' ? 'B' : 'A') + parts[part][1..]
            : TestKeys.Encode(new byte[length]);

        (string? Content, int Wraps, int Contents) answer = CountFailures(reader, string.Join('.', parts));

        answer.Should().Be((null, 1, 1));
    }

    /// <summary>Each decryption key must be one.</summary>
    [Fact(DisplayName = "EncryptedTokenReader: refuses a list with a null in it")]
    public void Should_Throw_When_AKeyIsNull()
    {
        Action act = () => _ = new EncryptedTokenReader([null!]); // The null is what this test is about.

        act.Should().Throw<ArgumentException>().WithMessage("*null*");
    }

    /// <summary>Opens a token, and counts the wraps and the contents that .NET refused on this thread meanwhile.</summary>
    private static (string? Content, int Wraps, int Contents) CountFailures(EncryptedTokenReader reader, string token)
    {
        int thread = Environment.CurrentManagedThreadId;

        // .NET throws some exceptions again on their way up, and a set counts each one once.
        var errors = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
        void Count(object? sender, FirstChanceExceptionEventArgs e)
        {
            if (Environment.CurrentManagedThreadId == thread)
            {
                errors.Add(e.Exception);
            }
        }

        AppDomain.CurrentDomain.FirstChanceException += Count;
        try
        {
            string? content = Open(reader, token);
            int contents = errors.OfType<AuthenticationTagMismatchException>().Count();

            return (content, errors.Count - contents, contents);
        }
        finally
        {
            AppDomain.CurrentDomain.FirstChanceException -= Count;
        }
    }

    private static string? Open(EncryptedTokenReader reader, string token)
    {
        TokenFormCheck.TryRead(token, out TokenForm? form, out _).Should().BeTrue("the token has the right form");
        reader.TryOpen(form!, out string? content); // Not null when the form is right.

        return content;
    }
}
