using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests keys whose numbers are right, but which say that they are of another kind or on another curve.</summary>
public class EncryptionKeyKindTests
{
    /// <summary>Changes of the parameters that a right P-384 key object gives out.</summary>
    private static readonly Dictionary<string, Func<ECDiffieHellman, ECParameters>> s_wrongObjects = new()
    {
        ["a point that is not on the curve"] = pair =>
        {
            ECParameters parameters = pair.ExportParameters(includePrivateParameters: false);
            parameters.Q.Y = parameters.Q.X;

            return parameters;
        },
        ["the name of another curve"] = pair => new ECParameters
        {
            Curve = ECCurve.NamedCurves.brainpoolP384r1,
            Q = pair.ExportParameters(includePrivateParameters: false).Q,
        },
        ["a curve that is written out"] = pair => pair.ExportExplicitParameters(includePrivateParameters: false),
    };

    /// <summary>One row for each wrong key object.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongObjects => TestRows.Named(s_wrongObjects.Keys);

    /// <summary>The library checks what a key object gives out, because the object can be of any class.</summary>
    [Theory(DisplayName = "EncryptionKey: refuses a key object with")]
    [MemberData(nameof(WrongObjects))]
    public void Should_NameCurve_When_ObjectIsWrong(string name)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        using var right = new FixedPublicKey(pair.ExportParameters(includePrivateParameters: false));
        Action control = () => EncryptionKey.FromECDiffieHellman(right);
        control.Should().NotThrow("the right parameters are the control");
        using var wrong = new FixedPublicKey(s_wrongObjects[name](pair));

        Action act = () => EncryptionKey.FromECDiffieHellman(wrong);

        act.Should().Throw<ArgumentException>().WithMessage("*P-384*");
    }

    /// <summary>A JSON Web Key must also say that it is an EC key on P-384.</summary>
    [Theory(DisplayName = "Encryption keys: refuse a JSON Web Key with")]
    [InlineData("kty", "OKP", Label = "another kty")]
    [InlineData("crv", "P-521", Label = "another crv")]
    public void Should_NameKey_When_KindOrCurveIsWrong(string member, string value)
    {
        using ECDiffieHellman pair = TestEncryption.NewP384();
        JsonObject publicJwk = TestEncryption.Public(pair, "enc-1");
        JsonObject privateJwk = TestEncryption.Private(pair, "enc-1");
        Action publicKey = () => EncryptionKey.FromJsonWebKey(publicJwk.ToJsonWebKey());
        Action privateKey = () => DecryptionKey.FromJsonWebKey(privateJwk.ToJsonWebKey()).Dispose();
        publicKey.Should().NotThrow("the right key is the control");
        privateKey.Should().NotThrow("the right key is the control");

        publicJwk[member] = value;
        privateJwk[member] = value;

        publicKey.Should().Throw<ArgumentException>().WithMessage("*enc-1*");
        privateKey.Should().Throw<ArgumentException>().WithMessage("*enc-1*");
    }

    /// <summary>A public key object that gives out these parameters.</summary>
    private sealed class FixedPublicKey(ECParameters parameters) : ECDiffieHellmanPublicKey
    {
        /// <inheritdoc/>
        public override ECParameters ExportParameters() => parameters;
    }
}
