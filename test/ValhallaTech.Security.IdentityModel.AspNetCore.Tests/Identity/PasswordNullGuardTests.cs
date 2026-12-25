using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using ValhallaTech.Security.IdentityModel.AspNetCore.TagHelpers;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.Identity;

/// <summary>Checks that the password types refuse a null they do not allow, and name the parameter.</summary>
// A null-forgiving "!" in this class passes null on purpose, to test the guard that refuses it.
public class PasswordNullGuardTests
{
    private readonly IHtmlGenerator _generator = new Mock<IHtmlGenerator>().Object;
    private readonly IOptions<IdentityOptions> _options = Options.Create(new IdentityOptions());

    /// <summary>The one step needs a builder.</summary>
    [Fact]
    public void Should_NameTheBuilder_When_BuilderIsNull()
    {
        Action act = () => ((IdentityBuilder)null!).AddExtendedPasswordRules(_ => { });

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("builder");
    }

    /// <summary>The one step needs a function that sets the rules, and fails before it changes the app's setup.</summary>
    [Fact]
    public void Should_NameTheFunctionAndAddNothing_When_ConfigureIsNull()
    {
        var services = new ServiceCollection();
        var builder = new IdentityBuilder(typeof(IdentityUser), services);
        Action act = () => builder.AddExtendedPasswordRules(null!);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("configure");
        services.Should().BeEmpty();
    }

    /// <summary>The validator needs a user manager.</summary>
    [Fact]
    public async Task Should_NameTheManager_When_ManagerIsNull()
    {
        var validator = new ExtendedPasswordValidator<IdentityUser>(null);
        Func<Task> act = () => validator.ValidateAsync(null!, new IdentityUser(), "password");

        await act.Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("manager");
    }

    /// <summary>The validator needs a user.</summary>
    [Fact]
    public async Task Should_NameTheUser_When_UserIsNull()
    {
        var validator = new ExtendedPasswordValidator<IdentityUser>(null);
        using UserManager<IdentityUser> manager = CreateUserManager();
        Func<Task> act = () => validator.ValidateAsync(manager, null!, "password");

        await act.Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("user");
    }

    /// <summary>The check for repeated characters needs a password.</summary>
    [Fact]
    public void Should_NameThePassword_When_PasswordIsNull()
    {
        var validator = new ExtendedPasswordValidator<IdentityUser>(null);
        Action act = () => validator.HasConsecutiveCharacters(null!, 3);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("password");
    }

    /// <summary>The form tag needs an HTML generator.</summary>
    [Fact]
    public void Should_NameTheGenerator_When_GeneratorIsNull()
    {
        Action act = () => _ = new NewPasswordTagHelper(null!, _options);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("generator");
    }

    /// <summary>The form tag needs an accessor for the options.</summary>
    [Fact]
    public void Should_NameTheAccessor_When_AccessorIsNull()
    {
        Action act = () => _ = new NewPasswordTagHelper(_generator, null!);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("optionsAccessor");
    }

    /// <summary>The form tag needs the context that Razor gives it.</summary>
    [Fact]
    public void Should_NameTheContext_When_ContextIsNull()
    {
        var output = new TagHelperOutput("newpassword", [], (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));
        Action act = () => new NewPasswordTagHelper(_generator, _options).Process(null!, output);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("context");
    }

    /// <summary>The form tag needs an element to write.</summary>
    [Fact]
    public void Should_NameTheOutput_When_OutputIsNull()
    {
        var context = new TagHelperContext("newpassword", [], new Dictionary<object, object>(), "id");
        Action act = () => new NewPasswordTagHelper(_generator, _options).Process(context, null!);

        act.Should().ThrowExactly<ArgumentNullException>().WithParameterName("output");
    }

    private static UserManager<IdentityUser> CreateUserManager()
        => new(new Mock<IUserStore<IdentityUser>>().Object, null!, null!, null!, null!, null!, null!, null!, null!);
}
