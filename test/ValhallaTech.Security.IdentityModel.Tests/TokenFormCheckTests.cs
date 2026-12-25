using System.Collections.Generic;
using System.Text.Json;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="TokenFormCheck"/>.</summary>
public class TokenFormCheckTests
{
    private const string Claims = "e30";
    private const string Signature = "c2lnbmF0dXJl";

    private static readonly string s_header = TestToken.Encode("""{"alg":"ES384","kid":"key"}""");
    private static readonly string s_good = $"{s_header}.{Claims}.{Signature}";

    private static readonly Dictionary<string, string> s_wrong = new()
    {
        ["empty text"] = "",
        ["one space"] = " ",
        ["two dots"] = "..",
        ["four dots"] = "....",
        ["one part"] = s_header,
        ["two parts"] = $"{s_header}.{Claims}",
        ["four parts"] = $"{s_good}.{Signature}",
        ["six parts"] = $"{s_good}.{Signature}.{Signature}.{Signature}",
        ["padding at the end"] = $"{s_good}=",
        ["a plus sign"] = $"{s_header}.{Claims}.c2ln+mF0dXJl",
        ["a slash"] = $"{s_header}.{Claims}.c2ln/mF0dXJl",
        ["a space inside"] = $"{s_header}.{Claims}.c2ln mF0dXJl",
        ["a line break inside"] = $"{s_header}.{Claims}.c2ln\nmF0dXJl",
        ["a line break at the end"] = $"{s_good}\n",
        ["a letter outside ASCII"] = $"{s_header}.{Claims}.c2ln\u00e9mF0dXJl",
        ["a header that is not JSON"] = WithHeader("marker-text"),
        ["a header that is a JSON array"] = WithHeader("""["marker-text"]"""),
        ["a header with more after the object"] = WithHeader("""{"alg":"ES384"} {}"""),
        ["a header with one name twice"] = WithHeader("""{"alg":"ES384","alg":"marker-text"}"""),
        ["a header with one name twice and once escaped"] = WithHeader("""{"alg":"ES384","\u0061lg":"marker-text"}"""),
        ["a header with crit"] = WithHeader("""{"alg":"ES384","crit":["marker-text"]}"""),
        ["a header with zip"] = WithHeader("""{"alg":"ES384","zip":"DEF"}"""),
    };

    /// <summary>One row for each wrong form.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongForms => TestRows.Named(s_wrong.Keys);

    /// <summary>A token in the right form comes back in parts, with its header read.</summary>
    [Theory(DisplayName = "TokenFormCheck: takes a token apart")]
    [InlineData(3, Label = "three parts")]
    [InlineData(5, Label = "five parts")]
    public void Should_GivePartsAndHeader_When_FormIsRight(int count)
    {
        string[] parts = count == 3
            ? [s_header, Claims, Signature]
            : [s_header, "a2V5", "aXY", "dGV4dA", "dGFn"];

        bool isRight = TokenFormCheck.TryRead(string.Join('.', parts), out TokenForm? form, out string? error);

        isRight.Should().BeTrue();
        error.Should().BeNull();
        form.Should().NotBeNull();
        form.Parts.Should().Equal(parts);
        form.Header.ValueKind.Should().Be(JsonValueKind.Object);
        form.Header.GetProperty("alg").GetString().Should().Be("ES384");
        form.Header.GetProperty("kid").GetString().Should().Be("key");
    }

    /// <summary>A wrong form is refused. The reason holds no text from the token.</summary>
    [Theory(DisplayName = "TokenFormCheck: refuses")]
    [MemberData(nameof(WrongForms))]
    public void Should_RefuseToken_When_FormIsWrong(string name)
    {
        ShouldBeRight(s_good);

        bool isRight = TokenFormCheck.TryRead(s_wrong[name], out TokenForm? form, out string? error);

        isRight.Should().BeFalse();
        form.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
        error.Should().NotContain("marker-text");
    }

    /// <summary>The longest token is read, and one more character is too many.</summary>
    [Fact(DisplayName = "TokenFormCheck: refuses a token over 250000 characters")]
    public void Should_RefuseToken_When_ItIsOverTheLongestLength()
    {
        // The header's length makes both lengths of the last part possible in base64url.
        string longest = $"{s_header}.{Claims}.".PadRight(250_000, 'A');

        ShouldBeRight(longest);
        bool isRight = TokenFormCheck.TryRead(longest + "A", out TokenForm? form, out string? error);

        isRight.Should().BeFalse();
        form.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    private static string WithHeader(string header) => $"{TestToken.Encode(header)}.{Claims}.{Signature}";

    private static void ShouldBeRight(string token) =>
        TokenFormCheck.TryRead(token, out _, out _).Should().BeTrue("the control token has the right form");
}
