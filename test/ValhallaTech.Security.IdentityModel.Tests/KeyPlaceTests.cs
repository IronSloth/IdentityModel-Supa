using System.Collections.Generic;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.Tests.Surface;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the types in which the core package takes and gives keys.</summary>
public class KeyPlaceTests
{
    private const string Jwk = "Microsoft.IdentityModel.Tokens.JsonWebKey";
    private const string Library = "ValhallaTech.Security.IdentityModel";
    private const string DotNet = "System.Security.Cryptography";
    private const string Collection = "System.Collections.Generic.ICollection";

    /// <summary>Every place that section 3.3.1 of the plan lists, also those that are not built yet.</summary>
    private static readonly Dictionary<string, string> s_planned = new()
    {
        ["SigningKey.FromECDsa: key"] = $"{DotNet}.ECDsa",
        ["SigningKey.FromMLDsa: key"] = $"{DotNet}.MLDsa",
        ["SigningKey.FromJsonWebKey: key"] = Jwk,
        ["TokenKey.ExportPublicKeySetAsync: keys"] = $"System.Collections.Generic.IEnumerable<{Library}.TokenKey>",
        ["TokenCreatorOptions.SigningKey"] = $"{Library}.SigningKey",
        ["TokenValidatorOptions.IssuerKeys"] = $"{Collection}<{Jwk}>",
        ["OutsideProvider.Keys"] = $"{Collection}<{Jwk}>",
        ["TokenValidatorOptions.DecryptionKeys"] = $"{Collection}<{Library}.DecryptionKey>",
        ["DecryptionKey.FromECDiffieHellman: key"] = $"{DotNet}.ECDiffieHellman",
        ["DecryptionKey.FromJsonWebKey: key"] = Jwk,
        ["EncryptionKey.FromECDiffieHellman: key"] = $"{DotNet}.ECDiffieHellmanPublicKey",
        ["EncryptionKey.FromJsonWebKey: key"] = Jwk,
        ["TokenCreator.CreateEncryptedAsync: recipient"] = $"{Library}.EncryptionKey",
    };

    /// <summary>The places that signed tokens need. They are built already.</summary>
    private static readonly string[] s_forSignedTokens =
    [
        "SigningKey.FromECDsa: key",
        "SigningKey.FromMLDsa: key",
        "SigningKey.FromJsonWebKey: key",
        "TokenKey.ExportPublicKeySetAsync: keys",
        "TokenCreatorOptions.SigningKey",
        "TokenValidatorOptions.IssuerKeys",
        "OutsideProvider.Keys",
    ];

    /// <summary>The package offers each key in exactly the type that the plan gives it, and in no other place.</summary>
    [Fact(DisplayName = "AC-14: the core package takes each key in its planned type")]
    [Trait("AC", "AC-14")]
    public void Should_TakeKeysInPlannedTypes_When_MembersAreListed()
    {
        var surface = new PublicSurface(typeof(TokenValidator).Assembly);

        IReadOnlyDictionary<string, string> places = KeyPlaces.Find(surface, s_planned.Keys);

        places.Keys.Should().Contain(s_forSignedTokens);
        places.Should().BeSubsetOf(s_planned);
    }
}
