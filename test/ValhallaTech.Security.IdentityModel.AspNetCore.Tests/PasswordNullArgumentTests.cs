using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using ValhallaTech.Security.IdentityModel.AspNetCore.TagHelpers;
using ValhallaTech.Security.IdentityModel.Tests.Surface;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Tests what the password members do with null where it is not allowed.</summary>
public class PasswordNullArgumentTests
{
    /// <summary>Null where it is not allowed is an error that names the parameter.</summary>
    [Fact(DisplayName = "AC-61: every public constructor and method for passwords refuses a wrong null")]
    [Trait("AC", "AC-61")]
    public async Task Should_NameParameter_When_ArgumentIsNull()
    {
        var samples = new Dictionary<Type, Func<object>>
        {
            [typeof(IOptions<IdentityOptions>)] = () => Options.Create(new IdentityOptions()),
            [typeof(UserManager<IdentityUser>)] = NewUserManager,
            [typeof(IdentityBuilder)] = () => new IdentityBuilder(typeof(IdentityUser), new ServiceCollection()),
            [typeof(TagHelperContext)] = () => new TagHelperContext([], new Dictionary<object, object>(), "id"),
            [typeof(TagHelperOutput)] = () => new TagHelperOutput(
                "newpassword",
                [],
                (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent())),
        };
        using var calls = new NullArguments(samples, typeof(IdentityUser));

        IReadOnlyList<string> mistakes = await calls.FindMistakesAsync(
            new PublicSurface(typeof(TokenAuthenticationOptions).Assembly).Members.Where(IsPasswordMember));

        string.Join(Environment.NewLine, mistakes).Should().BeEmpty();
    }

    /// <summary>Whether the member belongs to the password part of the package, which has namespaces of its own.</summary>
    internal static bool IsPasswordMember(MemberInfo member) =>
        member.DeclaringType?.Namespace == typeof(ExtendedPasswordOptions).Namespace
        || member.DeclaringType?.Namespace == typeof(NewPasswordTagHelper).Namespace;

    private static UserManager<IdentityUser> NewUserManager() =>
        // The user manager allows null for each of these services, though its parameters do not say so.
        new(Mock.Of<IUserStore<IdentityUser>>(), null!, null!, null!, null!, null!, null!, null!, null!);
}
