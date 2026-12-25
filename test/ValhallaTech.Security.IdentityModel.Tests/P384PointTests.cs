using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Unit tests of <see cref="P384Point"/>.</summary>
public class P384PointTests
{
    /// <summary>The field prime p of the curve, from SP 800-186 section 3.2.1.4.</summary>
    private const string P =
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

    /// <summary>The x of the base point G, from the same section.</summary>
    private const string Gx =
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";

    /// <summary>The y of the base point G.</summary>
    private const string Gy =
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";

    /// <summary>The x of a point that starts with a zero byte.</summary>
    private const string ShortX =
        "00c5fd35c9153dcdeb3342f856c5ded4d354b075ceec33c73e6c1e7e8fcc907e1b6e8330f7e228195b26b8c9516bc8ac";

    /// <summary>The y that belongs to <see cref="ShortX"/>.</summary>
    private const string YOfShortX =
        "350611db0cf5c617fe0199ad4bd45b1b4b6416cb47a3c8f9f45766c3c2bb6474c9605e22b5b66bab0642d13948c1c536";

    /// <summary>The y of a point whose x is 0.</summary>
    private const string YOfZero =
        "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1";

    /// <summary>The x of a point whose y is 1.</summary>
    private const string XOfOne =
        "2261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78";

    /// <summary>The number 1 plus the field prime.</summary>
    private const string OnePlusP =
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000000";

    private static readonly string s_zero = new('0', 96);
    private static readonly string s_one = "1".PadLeft(96, '0');

    /// <summary>Two coordinates that are no point, and the point that they come from.</summary>
    private static readonly Dictionary<string, (string X, string Y, string RightX, string RightY)> s_noPoints = new()
    {
        ["y changed by one bit"] = (Gx, Gy[..^1] + "e", Gx, Gy),
        ["x and y exchanged"] = (Gy, Gx, Gx, Gy),
        ["x = 0 and y = 0"] = (s_zero, s_zero, s_zero, YOfZero),
        ["x equal to the field prime"] = (P, YOfZero, s_zero, YOfZero),
        ["y above the field prime"] = (XOfOne, OnePlusP, XOfOne, s_one),
        ["x of 47 bytes"] = (ShortX[2..], YOfShortX, ShortX, YOfShortX),
        ["x of 49 bytes"] = ("00" + ShortX, YOfShortX, ShortX, YOfShortX),
        ["y of 47 bytes"] = (Gx, Gy[2..], Gx, Gy),
        ["y of 49 bytes"] = (Gx, "00" + Gy, Gx, Gy),
        ["empty coordinates"] = ("", "", Gx, Gy),
    };

    /// <summary>JSON values that are no sender key. Each is made from a right one.</summary>
    private static readonly Dictionary<string, Func<JsonObject, JsonNode?>> s_wrongKeys = new()
    {
        ["null"] = _ => null,
        ["a text"] = _ => "epk",
        ["a list"] = epk => new JsonArray(epk),
        ["an empty object"] = _ => new JsonObject(),
        ["no kty"] = epk => Without(epk, "kty"),
        ["kty OKP"] = epk => epk.With("kty", "OKP"),
        ["no crv"] = epk => Without(epk, "crv"),
        ["crv P-256"] = epk => epk.With("crv", "P-256"),
        ["crv that is a number"] = epk => epk.With("crv", 384),
        ["no x"] = epk => Without(epk, "x"),
        ["no y"] = epk => Without(epk, "y"),
        ["x that is a number"] = epk => epk.With("x", 1),
        ["x that is not base64url"] = epk => epk.With("x", "A"),
        ["x of 47 bytes"] = epk => epk.With("x", TestKeys.Encode(Convert.FromHexString(ShortX[2..]))),
        ["a point that is not on the curve"] = epk => epk.With("y", epk["x"]?.DeepClone()),
        ["a private part"] = epk => epk.With("d", TestKeys.Encode(new byte[48])),
    };

    /// <summary>One row for each pair of coordinates.</summary>
    public static IEnumerable<TheoryDataRow<string>> NoPoints => TestRows.Named(s_noPoints.Keys);

    /// <summary>One row for each wrong key.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongKeys => TestRows.Named(s_wrongKeys.Keys);

    /// <summary>The base point and points with unusual coordinates are on the curve.</summary>
    [Theory(DisplayName = "P384Point: is on the curve")]
    [InlineData(Gx, Gy, Label = "the base point")]
    [InlineData(ShortX, YOfShortX, Label = "a point whose x starts with a zero byte")]
    [InlineData("0", YOfZero, Label = "the point with x = 0")]
    [InlineData(XOfOne, "1", Label = "a point with y = 1")]
    public void Should_BeOnTheCurve_When_PointSatisfiesTheEquation(string x, string y)
    {
        bool isOnCurve = IsOnCurve(x.PadLeft(96, '0'), y.PadLeft(96, '0'));

        isOnCurve.Should().BeTrue();
    }

    /// <summary>The public part of a key that .NET made is on the curve.</summary>
    [Fact(DisplayName = "P384Point: is on the curve for a new key of .NET")]
    public void Should_BeOnTheCurve_When_DotNetMadeTheKey()
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        ECPoint point = key.ExportParameters(includePrivateParameters: false).Q;

        bool isOnCurve = P384Point.IsOnCurve(point.X, point.Y);

        isOnCurve.Should().BeTrue();
    }

    /// <summary>Coordinates of the wrong length, outside the field or off the curve are refused.</summary>
    [Theory(DisplayName = "P384Point: is not on the curve")]
    [MemberData(nameof(NoPoints))]
    public void Should_NotBeOnTheCurve_When_CoordinatesAreWrong(string name)
    {
        (string x, string y, string rightX, string rightY) = s_noPoints[name];
        IsOnCurve(rightX, rightY).Should().BeTrue("the point in its right form is the control");

        bool isOnCurve = IsOnCurve(x, y);

        isOnCurve.Should().BeFalse();
    }

    /// <summary>A right <c>epk</c> gives its point, with 48 bytes for each coordinate.</summary>
    [Fact(DisplayName = "P384Point: reads the point of a sender key")]
    public void Should_GiveThePoint_When_SenderKeyIsRight()
    {
        bool isRead = P384Point.TryRead(ToElement(NewSenderKey()), out ECPoint point);

        isRead.Should().BeTrue();
        point.X.Should().Equal(Convert.FromHexString(ShortX));
        point.Y.Should().Equal(Convert.FromHexString(YOfShortX));
    }

    /// <summary>Any other JSON value gives no point, and never an exception.</summary>
    [Theory(DisplayName = "P384Point: refuses a sender key with")]
    [MemberData(nameof(WrongKeys))]
    public void Should_GiveNoPoint_When_SenderKeyIsWrong(string name)
    {
        P384Point.TryRead(ToElement(NewSenderKey()), out _).Should().BeTrue("the right key is the control");

        bool isRead = P384Point.TryRead(ToElement(s_wrongKeys[name](NewSenderKey())), out ECPoint point);

        isRead.Should().BeFalse();
        point.X.Should().BeNull();
        point.Y.Should().BeNull();
    }

    private static bool IsOnCurve(string x, string y) =>
        P384Point.IsOnCurve(Convert.FromHexString(x), Convert.FromHexString(y));

    private static JsonObject NewSenderKey() => new()
    {
        ["kty"] = "EC",
        ["crv"] = "P-384",
        ["x"] = TestKeys.Encode(Convert.FromHexString(ShortX)),
        ["y"] = TestKeys.Encode(Convert.FromHexString(YOfShortX)),
    };

    private static JsonObject Without(JsonObject json, string name)
    {
        json.Remove(name);
        return json;
    }

    private static JsonElement ToElement(JsonNode? json) => JsonElement.Parse(json?.ToJsonString() ?? "null");
}
