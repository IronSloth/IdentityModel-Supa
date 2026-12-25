using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the settings that a <see cref="TokenValidator"/> refuses (rows E-7 to E-10 of the plan's table).</summary>
public class ValidatorSettingTests
{
    private const string Provider = "https://provider.test";

    /// <summary>Keys for the main issuer that are an error, when the app made no choice.</summary>
    private static readonly Dictionary<string, Func<JsonObject>> s_wrongIssuerKeys = new()
    {
        ["off the list"] = () => TestKeys.NewPublic(ECCurve.NamedCurves.nistP256, "bad-key", "ES256"),
        ["for an algorithm without its choice"] = () => TestKeys.NewPublic(ECCurve.NamedCurves.nistP521, "bad-key", "ES512"),
        ["for encryption"] = () => TestKeys.NewPublic("bad-key").With("use", "enc"),
        ["of an outside provider's kind"] = () => TestKeys.PublicRsa(3072, "bad-key", "RS256"),
        ["with its private part"] = NewPrivateKey,
    };

    /// <summary>Keys for an outside provider with <c>RS256</c> that are an error.</summary>
    private static readonly Dictionary<string, Func<JsonObject>> s_wrongProviderKeys = new()
    {
        ["of 2048 bits"] = () => TestKeys.PublicRsa(2048, "bad-key", "RS256"),
        ["for another algorithm"] = () => TestKeys.PublicRsa(3072, "bad-key", "PS256"),
        ["of the main issuer's kind"] = () => TestKeys.NewPublic("bad-key"),
        ["with its private part"] = () => TestKeys.PrivateRsa(3072, "bad-key", "RS256"),
    };

    /// <summary>One row for each wrong key of the main issuer.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongIssuerKeys => TestRows.Named(s_wrongIssuerKeys.Keys);

    /// <summary>One row for each wrong key of an outside provider.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongProviderKeys => TestRows.Named(s_wrongProviderKeys.Keys);

    /// <summary>The main issuer cannot be an outside provider too.</summary>
    [Fact(DisplayName = "E-7: refuses the main issuer as an outside provider")]
    public void Should_NameIssuer_When_MainIssuerIsAlsoAnOutsideProvider()
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.OutsideProviders.Add(ProviderWithKey(TestToken.Issuer));

        ShouldRefuse(options).WithMessage($"*{TestToken.Issuer}*");
    }

    /// <summary>One outside provider cannot be named twice, also not with two algorithms.</summary>
    [Fact(DisplayName = "E-7: refuses an outside provider that is named twice")]
    public void Should_NameIssuer_When_OutsideProviderIsNamedTwice()
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.OutsideProviders.Add(ProviderWithKey(Provider));
        options.OutsideProviders.Add(new OutsideProvider(Provider, "PS256")
        {
            Keys = { TestKeys.PublicRsa(3072, "p2", "PS256").ToJsonWebKey() },
        });

        ShouldRefuse(options).WithMessage($"*{Provider}*");
    }

    /// <summary>The main issuer's keys are given or read, and never both.</summary>
    [Fact(DisplayName = "E-8: refuses keys and a metadata address for the main issuer")]
    public void Should_NameBothSettings_When_IssuerHasKeysAndMetadataAddress()
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.MetadataAddress = $"{TestToken.Issuer}/metadata";

        ShouldRefuse(options)
            .WithMessage($"*{nameof(TokenValidatorOptions.IssuerKeys)}*")
            .WithMessage($"*{nameof(TokenValidatorOptions.MetadataAddress)}*");
    }

    /// <summary>An outside provider's keys are given or read, and never both.</summary>
    [Fact(DisplayName = "E-8: refuses keys and a metadata address for an outside provider")]
    public void Should_NameBothSettings_When_ProviderHasKeysAndMetadataAddress()
    {
        TokenValidatorOptions options = OptionsWithKey();
        OutsideProvider provider = ProviderWithKey(Provider);
        provider.MetadataAddress = $"{Provider}/metadata";
        options.OutsideProviders.Add(provider);

        ShouldRefuse(options)
            .WithMessage($"*{nameof(OutsideProvider.Keys)}*")
            .WithMessage($"*{nameof(OutsideProvider.MetadataAddress)}*");
    }

    /// <summary>The main issuer's keys are read over https only.</summary>
    [Theory(DisplayName = "E-9: refuses for the main issuer")]
    [InlineData("http://issuer.test", null, "Issuer", Label = "an http issuer")]
    [InlineData("issuer.test", null, "Issuer", Label = "an issuer that is not an address")]
    [InlineData(TestToken.Issuer, "http://issuer.test/metadata", "MetadataAddress", Label = "an http metadata address")]
    [InlineData(TestToken.Issuer, "/metadata", "MetadataAddress", Label = "a metadata address without a host")]
    public void Should_NameSetting_When_IssuerAddressIsNotHttps(string issuer, string? metadataAddress, string setting)
    {
        var options = new TokenValidatorOptions
        {
            Issuer = issuer,
            Audience = TestToken.Audience,
            MetadataAddress = metadataAddress,
        };

        ShouldRefuse(options).WithMessage($"*{setting}*");
    }

    /// <summary>An outside provider's keys are read over https only.</summary>
    [Theory(DisplayName = "E-9: refuses for an outside provider")]
    [InlineData("http://provider.test", null, "Issuer", Label = "an http issuer")]
    [InlineData(Provider, "http://provider.test/metadata", "MetadataAddress", Label = "an http metadata address")]
    public void Should_NameSetting_When_ProviderAddressIsNotHttps(string issuer, string? metadataAddress, string setting)
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.OutsideProviders.Add(new OutsideProvider(issuer, "RS256") { MetadataAddress = metadataAddress });

        ShouldRefuse(options).WithMessage($"*{setting}*");
    }

    /// <summary>A key that the app gave for the main issuer must count, and must be public only.</summary>
    [Theory(DisplayName = "E-10: refuses a given key of the main issuer")]
    [MemberData(nameof(WrongIssuerKeys))]
    public void Should_NameKeyId_When_GivenIssuerKeyIsWrong(string name)
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.IssuerKeys.Add(s_wrongIssuerKeys[name]().ToJsonWebKey());

        ShouldRefuse(options).WithMessage("*bad-key*");
    }

    /// <summary>A key that the app gave for an outside provider must count, and must be public only.</summary>
    [Theory(DisplayName = "E-10: refuses a given key of an outside provider")]
    [MemberData(nameof(WrongProviderKeys))]
    public void Should_NameKeyId_When_GivenProviderKeyIsWrong(string name)
    {
        TokenValidatorOptions options = OptionsWithKey();
        OutsideProvider provider = ProviderWithKey(Provider);
        provider.Keys.Add(s_wrongProviderKeys[name]().ToJsonWebKey());
        options.OutsideProviders.Add(provider);

        ShouldRefuse(options).WithMessage("*bad-key*");
    }

    /// <summary>Two given keys of the main issuer cannot have one ID.</summary>
    [Fact(DisplayName = "E-10: refuses two given keys of the main issuer with one ID")]
    public void Should_NameKeyId_When_GivenIssuerKeyIdRepeats()
    {
        TokenValidatorOptions options = OptionsWithKey();
        options.IssuerKeys.Add(TestKeys.NewPublic("bad-key").ToJsonWebKey());
        options.IssuerKeys.Add(TestKeys.NewPublic("bad-key").ToJsonWebKey());

        ShouldRefuse(options).WithMessage("*bad-key*");
    }

    /// <summary>Two given keys of an outside provider cannot have one ID.</summary>
    [Fact(DisplayName = "E-10: refuses two given keys of an outside provider with one ID")]
    public void Should_NameKeyId_When_GivenProviderKeyIdRepeats()
    {
        TokenValidatorOptions options = OptionsWithKey();
        OutsideProvider provider = ProviderWithKey(Provider);
        provider.Keys.Add(TestKeys.PublicRsa(3072, "bad-key", "RS256").ToJsonWebKey());
        provider.Keys.Add(TestKeys.PublicRsa(3072, "bad-key", "RS256").ToJsonWebKey());
        options.OutsideProviders.Add(provider);

        ShouldRefuse(options).WithMessage("*bad-key*");
    }

    private static TokenValidatorOptions OptionsWithKey() => new()
    {
        Issuer = TestToken.Issuer,
        Audience = TestToken.Audience,
        IssuerKeys = { TestKeys.NewPublic("k1").ToJsonWebKey() },
    };

    private static OutsideProvider ProviderWithKey(string issuer) => new(issuer, "RS256")
    {
        Keys = { TestKeys.PublicRsa(3072, "p1", "RS256").ToJsonWebKey() },
    };

    private static JsonObject NewPrivateKey()
    {
        using ECDsa key = TestKeys.NewP384();
        return TestKeys.Private(key, "bad-key", "ES384");
    }

    private static AwesomeAssertions.Specialized.ExceptionAssertions<ArgumentException> ShouldRefuse(
        TokenValidatorOptions options)
    {
        Action act = () => _ = new TokenValidator(options);

        return act.Should().Throw<ArgumentException>();
    }
}
