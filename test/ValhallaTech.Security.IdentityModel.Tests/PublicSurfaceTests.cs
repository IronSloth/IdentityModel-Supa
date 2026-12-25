using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.Tests.Surface;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests the public members of the core package as a whole. Reflection finds them, so new members are tested as they come.
/// </summary>
public class PublicSurfaceTests
{
    /// <summary>The members that loosen a rule. The plan lists them in section 3.3.2.</summary>
    private static readonly string[] s_namedChoices =
    [
        "TokenCreatorOptions.AllowES512",
        "TokenCreatorOptions.AllowMLDsa",
        "TokenValidatorOptions.AllowES512",
        "TokenValidatorOptions.AllowMLDsa",
        "TokenValidatorOptions.OutsideProviders",
        "TokenValidatorOptions.TokenType",
        "OutsideProvider.TokenType",
        "TokenKey.ExportPrivateJwkAsync(CancellationToken ct)",
    ];

    /// <summary>
    /// Every other public member that the plan lists in section 3.3.1, also those that are not built yet. None of them
    /// loosens a rule.
    /// </summary>
    private static readonly string[] s_ordinaryMembers =
    [
        "SigningAlgorithms.ES384",
        "SigningAlgorithms.ES512",
        "SigningAlgorithms.MLDsa65",
        "SigningAlgorithms.MLDsa87",
        "TokenKey.Algorithm",
        "TokenKey.ExportPublicJwkAsync(CancellationToken ct)",
        "TokenKey.ExportPublicKeySetAsync(IEnumerable<TokenKey> keys, CancellationToken ct)",
        "TokenKey.Dispose()",
        "SigningKey.Generate(String algorithm)",
        "SigningKey.FromECDsa(ECDsa key, String algorithm, String keyId)",
        "SigningKey.FromMLDsa(MLDsa key, String keyId)",
        "SigningKey.FromJsonWebKey(JsonWebKey key)",
        "OpenBaoSigningKey(OpenBaoOptions options, TimeProvider timeProvider)",
        "OpenBaoOptions.Address",
        "OpenBaoOptions.KeyName",
        "OpenBaoOptions.MountPath",
        "OpenBaoOptions.GetToken",
        "OpenBaoOptions.BackchannelHttpHandler",
        "DecryptionKey.Generate()",
        "DecryptionKey.FromECDiffieHellman(ECDiffieHellman key, String keyId)",
        "DecryptionKey.FromJsonWebKey(JsonWebKey key)",
        "EncryptionKey.FromECDiffieHellman(ECDiffieHellmanPublicKey key, String keyId)",
        "EncryptionKey.FromJsonWebKey(JsonWebKey key)",
        "TokenCreator(TokenCreatorOptions options, TimeProvider timeProvider)",
        "TokenCreator.CreateSignedAsync(TokenDescription token, CancellationToken ct)",
        "TokenCreator.CreateEncryptedAsync(TokenDescription token, EncryptionKey recipient, CancellationToken ct)",
        "TokenCreatorOptions.Issuer",
        "TokenCreatorOptions.SigningKey",
        "TokenDescription.Audience",
        "TokenDescription.Subject",
        "TokenDescription.Lifetime",
        "TokenDescription.TokenType",
        "TokenDescription.Claims",
        "TokenValidator(TokenValidatorOptions options, TimeProvider timeProvider)",
        "TokenValidator.CheckAsync(String token, CancellationToken ct)",
        "TokenValidatorOptions.Issuer",
        "TokenValidatorOptions.Audience",
        "TokenValidatorOptions.IssuerKeys",
        "TokenValidatorOptions.DecryptionKeys",
        "TokenValidatorOptions.MetadataAddress",
        "TokenValidatorOptions.BackchannelHttpHandler",
        "OutsideProvider(String issuer, String algorithm)",
        "OutsideProvider.Issuer",
        "OutsideProvider.Algorithm",
        "OutsideProvider.Keys",
        "OutsideProvider.MetadataAddress",
        "TokenCheckResult.IsValid",
        "TokenCheckResult.Identity",
        "TokenCheckResult.Error",
        "TokenCheckResult.IssuerUnavailable",
    ];

    /// <summary>The places in section 3.3.1 that take text which is not a key: names, addresses, claims and tokens.</summary>
    private static readonly string[] s_textThatIsNoKey =
    [
        "SigningKey.Generate(String algorithm): algorithm",
        "SigningKey.FromECDsa(ECDsa key, String algorithm, String keyId): algorithm",
        "SigningKey.FromECDsa(ECDsa key, String algorithm, String keyId): keyId",
        "SigningKey.FromMLDsa(MLDsa key, String keyId): keyId",
        "OpenBaoOptions.KeyName",
        "OpenBaoOptions.MountPath",
        "OpenBaoOptions.GetToken",
        "DecryptionKey.FromECDiffieHellman(ECDiffieHellman key, String keyId): keyId",
        "EncryptionKey.FromECDiffieHellman(ECDiffieHellmanPublicKey key, String keyId): keyId",
        "TokenCreatorOptions.Issuer",
        "TokenDescription.Audience",
        "TokenDescription.Subject",
        "TokenDescription.TokenType",
        "TokenDescription.Claims",
        "TokenValidator.CheckAsync(String token, CancellationToken ct): token",
        "TokenValidatorOptions.Issuer",
        "TokenValidatorOptions.Audience",
        "TokenValidatorOptions.TokenType",
        "TokenValidatorOptions.MetadataAddress",
        "OutsideProvider(String issuer, String algorithm): issuer",
        "OutsideProvider(String issuer, String algorithm): algorithm",
        "OutsideProvider.TokenType",
        "OutsideProvider.MetadataAddress",
    ];

    private static readonly PublicSurface s_surface = new(typeof(TokenValidator).Assembly);

    /// <summary>Text and raw bytes go in only as names, addresses, claims and tokens, and never as a key.</summary>
    [Fact(DisplayName = "AC-14 T-15: no public member of the core package takes text or bytes as a key")]
    [Trait("AC", "AC-14")]
    public void Should_TakeNoTextAsKey_When_MembersAreListed()
    {
        string[] places = [.. s_surface.PlacesThatTakeTextOrBytes()];

        places.Should().Contain(
            "SigningKey.FromMLDsa(MLDsa key, String keyId): keyId",
            "the listing finds places that take text");
        string.Join(Environment.NewLine, places.Except(s_textThatIsNoKey)).Should().BeEmpty();
    }

    /// <summary>
    /// A member that is on neither list could loosen a rule unseen. The failure names the class that a setting comes from.
    /// </summary>
    [Fact(DisplayName = "AC-17: every public member of the core package is a listed choice or an ordinary setting")]
    [Trait("AC", "AC-17")]
    public void Should_ListEveryMember_When_MembersAreListed()
    {
        string[] members = [.. s_surface.MemberNames()];

        members.Should().OnlyHaveUniqueItems("one name stands for one member");
        members.Should().Contain(s_namedChoices);
        string.Join(Environment.NewLine, members.Except(s_namedChoices).Except(s_ordinaryMembers)).Should().BeEmpty();
    }

    /// <summary>An app gets the strict rules until it makes a choice.</summary>
    [Fact(DisplayName = "AC-17: every named choice of the core package is off by default")]
    [Trait("AC", "AC-17")]
    public void Should_HaveEveryChoiceOff_When_OptionsAreNew()
    {
        var creatorOptions = new TokenCreatorOptions();
        var validatorOptions = new TokenValidatorOptions();
        var provider = new OutsideProvider("https://provider.test", "RS256");

        creatorOptions.AllowES512.Should().BeFalse();
        creatorOptions.AllowMLDsa.Should().BeFalse();
        validatorOptions.AllowES512.Should().BeFalse();
        validatorOptions.AllowMLDsa.Should().BeFalse();
        validatorOptions.OutsideProviders.Should().BeEmpty();
        validatorOptions.TokenType.Should().BeNull();
        provider.TokenType.Should().BeNull();
    }

    /// <summary>Every type and member that an app can see has a summary.</summary>
    [Fact(DisplayName = "AC-61: every public type and member of the core package has a summary")]
    [Trait("AC", "AC-61")]
    public void Should_HaveSummary_When_MemberIsVisible()
    {
        s_surface.Members.Should().NotBeEmpty();
        s_surface.Types.Concat(s_surface.Members)
            .Where(member => !s_surface.Documentation.IsDescribed(member))
            .Should().BeEmpty();
    }

    /// <summary>Every member that an app can see says where null is allowed.</summary>
    [Fact(DisplayName = "AC-61: every public member of the core package states its nulls")]
    [Trait("AC", "AC-61")]
    public void Should_StateNulls_When_MemberIsVisible()
    {
        s_surface.Members.Should().NotBeEmpty();
        s_surface.MembersWithUnknownNulls().Should().BeEmpty();
    }

    /// <summary>Null where it is not allowed is an error that names the parameter.</summary>
    [Fact(DisplayName = "AC-61: every public constructor and method of the core package refuses a wrong null")]
    [Trait("AC", "AC-61")]
    public async Task Should_NameParameter_When_ArgumentIsNull()
    {
        using var issuerKey = SigningKey.Generate();
        var samples = new Dictionary<Type, Func<object>>
        {
            [typeof(ECDsa)] = TestKeys.NewP384,
            [typeof(ECDiffieHellman)] = () => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384),
            [typeof(ECDiffieHellmanPublicKey)] = NewRecipientKey,
            [typeof(TokenDescription)] = () => new TokenDescription { Audience = TestToken.Audience },
            [typeof(TokenCreatorOptions)] =
                () => new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = issuerKey },
            [typeof(TokenValidatorOptions)] =
                () => new TokenValidatorOptions { Issuer = TestToken.Issuer, Audience = TestToken.Audience },
        };
        using var calls = new NullArguments(samples, typeof(object));

        IReadOnlyList<string> mistakes = await calls.FindMistakesAsync(s_surface.Members);

        string.Join(Environment.NewLine, mistakes).Should().BeEmpty();
    }

    private static ECDiffieHellmanPublicKey NewRecipientKey()
    {
        using var pair = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        return pair.PublicKey;
    }
}
