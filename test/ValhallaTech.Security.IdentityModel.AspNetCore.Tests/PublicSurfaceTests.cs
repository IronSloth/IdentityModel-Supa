using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.Tests.Surface;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// Tests the public members of the AspNetCore package as a whole. Reflection finds them, so new members are tested as they
/// come.
/// </summary>
public class PublicSurfaceTests
{
    /// <summary>The members that loosen a rule. The package's options inherit them all from the core package.</summary>
    private static readonly string[] s_namedChoices =
    [
        "TokenAuthenticationOptions.AllowES512 (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.AllowMLDsa (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.OutsideProviders (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.TokenType (from TokenValidatorOptions)",
    ];

    /// <summary>
    /// Every other public member that the plan lists in section 3.3.1, also those that are not built yet, the members of
    /// the password classes that it keeps, and what these classes inherit. None of them loosens a rule for tokens.
    /// </summary>
    private static readonly string[] s_ordinaryMembers =
    [
        "TokenAuthenticationExtensions.AddHouseTokenAuthentication(IServiceCollection services, Action<TokenAuthenticationOptions> configure)",
        "TokenAuthenticationOptions.DPoP",
        "TokenAuthenticationOptions.Issuer (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.Audience (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.IssuerKeys (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.DecryptionKeys (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.MetadataAddress (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.BackchannelHttpHandler (from TokenValidatorOptions)",
        "DPoPOptions.SharedProofRecord",
        "DPoPOptions.RunsAsOneCopy",
        "IDPoPProofRecord.TryAddAsync(String proofId, TimeSpan keepFor, CancellationToken ct)",
        "ExtendedPasswordOptions.MaxLength",
        "ExtendedPasswordOptions.MaxConsecutiveChars",
        "ExtendedPasswordOptions.RequiredLength (from PasswordOptions)",
        "ExtendedPasswordOptions.RequiredUniqueChars (from PasswordOptions)",
        "ExtendedPasswordOptions.RequireNonAlphanumeric (from PasswordOptions)",
        "ExtendedPasswordOptions.RequireLowercase (from PasswordOptions)",
        "ExtendedPasswordOptions.RequireUppercase (from PasswordOptions)",
        "ExtendedPasswordOptions.RequireDigit (from PasswordOptions)",
        "ExtendedPasswordValidator<TUser>(IdentityErrorDescriber errors)",
        "ExtendedPasswordValidator<TUser>.ValidateAsync(UserManager<TUser> manager, TUser user, String password)",
        "ExtendedPasswordValidator<TUser>.HasConsecutiveCharacters(String password, Int32 maxConsecutive)",
        "ExtendedIdentityErrorDescriber.PasswordTooLong(Int32 maxLength)",
        "ExtendedIdentityErrorDescriber.TooManyConsecutiveCharacters(Int32 maxConsecutiveChars)",
        "ExtendedPasswordExtensions.AddExtendedPasswordRules(IdentityBuilder builder, Action<ExtendedPasswordOptions> configure)",
        "NewPasswordTagHelper(IHtmlGenerator generator, IOptions<IdentityOptions> optionsAccessor)",
        "NewPasswordTagHelper.For (from InputTagHelper)",
        "NewPasswordTagHelper.Format (from InputTagHelper)",
        "NewPasswordTagHelper.FormName (from InputTagHelper)",
        "NewPasswordTagHelper.Generator (from InputTagHelper)",
        "NewPasswordTagHelper.InputTypeName (from InputTagHelper)",
        "NewPasswordTagHelper.Name (from InputTagHelper)",
        "NewPasswordTagHelper.Order (from InputTagHelper)",
        "NewPasswordTagHelper.Value (from InputTagHelper)",
        "NewPasswordTagHelper.ViewContext (from InputTagHelper)",
    ];

    /// <summary>
    /// The places that take text which is not a key: names and addresses for tokens, the ID of a proof, the password to
    /// check, and the text of a form field.
    /// </summary>
    private static readonly string[] s_textThatIsNoKey =
    [
        "TokenAuthenticationOptions.Issuer (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.Audience (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.TokenType (from TokenValidatorOptions)",
        "TokenAuthenticationOptions.MetadataAddress (from TokenValidatorOptions)",
        "IDPoPProofRecord.TryAddAsync(String proofId, TimeSpan keepFor, CancellationToken ct): proofId",
        "ExtendedPasswordValidator<TUser>.ValidateAsync(UserManager<TUser> manager, TUser user, String password): password",
        "ExtendedPasswordValidator<TUser>.HasConsecutiveCharacters(String password, Int32 maxConsecutive): password",
        "NewPasswordTagHelper.Format (from InputTagHelper)",
        "NewPasswordTagHelper.FormName (from InputTagHelper)",
        "NewPasswordTagHelper.InputTypeName (from InputTagHelper)",
        "NewPasswordTagHelper.Name (from InputTagHelper)",
        "NewPasswordTagHelper.Value (from InputTagHelper)",
    ];

    private static readonly PublicSurface s_surface = new(typeof(TokenAuthenticationOptions).Assembly);

    /// <summary>No text and no raw bytes go in as a key.</summary>
    [Fact(DisplayName = "AC-14 T-15: no public member of the AspNetCore package takes text or bytes as a key")]
    [Trait("AC", "AC-14")]
    public void Should_TakeNoTextAsKey_When_MembersAreListed()
    {
        string[] places = [.. s_surface.PlacesThatTakeTextOrBytes()];

        places.Should().Contain(
            "ExtendedPasswordValidator<TUser>.HasConsecutiveCharacters(String password, Int32 maxConsecutive): password",
            "the listing finds places that take text");
        string.Join(Environment.NewLine, places.Except(s_textThatIsNoKey)).Should().BeEmpty();
    }

    /// <summary>
    /// A member that is on neither list could loosen a rule unseen. The failure names the class that a setting comes from.
    /// </summary>
    [Fact(DisplayName = "AC-17: every public member of the AspNetCore package is a listed choice or an ordinary setting")]
    [Trait("AC", "AC-17")]
    public void Should_ListEveryMember_When_MembersAreListed()
    {
        string[] members = [.. s_surface.MemberNames()];

        members.Should().OnlyHaveUniqueItems("one name stands for one member");
        members.Should().Contain(s_namedChoices);
        string.Join(Environment.NewLine, members.Except(s_namedChoices).Except(s_ordinaryMembers)).Should().BeEmpty();
    }

    /// <summary>The API's options inherit the choices of the core package, and have them off too.</summary>
    [Fact(DisplayName = "AC-17: every named choice of the AspNetCore package is off by default")]
    [Trait("AC", "AC-17")]
    public void Should_HaveEveryChoiceOff_When_OptionsAreNew()
    {
        var options = new TokenAuthenticationOptions();

        options.AllowES512.Should().BeFalse();
        options.AllowMLDsa.Should().BeFalse();
        options.OutsideProviders.Should().BeEmpty();
        options.TokenType.Should().BeNull();
    }

    /// <summary>Every type and member that an app can see has a summary.</summary>
    [Fact(DisplayName = "AC-61: every public type and member of the AspNetCore package has a summary")]
    [Trait("AC", "AC-61")]
    public void Should_HaveSummary_When_MemberIsVisible()
    {
        s_surface.Members.Should().NotBeEmpty();
        s_surface.Types.Concat(s_surface.Members)
            .Where(member => !s_surface.Documentation.IsDescribed(member))
            .Should().BeEmpty();
    }

    /// <summary>Every member that an app can see says where null is allowed.</summary>
    [Fact(DisplayName = "AC-61: every public member of the AspNetCore package states its nulls")]
    [Trait("AC", "AC-61")]
    public void Should_StateNulls_When_MemberIsVisible()
    {
        s_surface.Members.Should().NotBeEmpty();
        s_surface.MembersWithUnknownNulls().Should().BeEmpty();
    }

    /// <summary>
    /// Null where it is not allowed is an error that names the parameter. <see cref="PasswordNullArgumentTests"/> covers
    /// the password members.
    /// </summary>
    [Fact(DisplayName = "AC-61: every public constructor and method for tokens in the AspNetCore package refuses a wrong null")]
    [Trait("AC", "AC-61")]
    public async Task Should_NameParameter_When_ArgumentIsNull()
    {
        var samples = new Dictionary<Type, Func<object>>
        {
            [typeof(IServiceCollection)] = () => new ServiceCollection(),
        };
        using var calls = new NullArguments(samples, typeof(object));

        IReadOnlyList<string> mistakes = await calls.FindMistakesAsync(
            s_surface.Members.Where(member => !PasswordNullArgumentTests.IsPasswordMember(member)));

        string.Join(Environment.NewLine, mistakes).Should().BeEmpty();
    }
}
