using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Checks how <c>AddExtendedPasswordRules</c> works together with the app's other Identity setup.</summary>
public class ExtendedPasswordSetupTests
{
    private const string TooManyRepeats = "TooManyConsecutiveCharacters";
    private const string DefaultMessage = "Passwords must not contain more than 3 identical characters in a row.";

    /// <summary>The step starts from every password setting that the app already made.</summary>
    [Fact]
    public async Task Should_StartFromEveryExistingSetting_When_AppSetsThemBeforeTheStep()
    {
        // Every setting gets a value that is not its default, so a setting that is not copied shows.
        PropertyInfo[] settings = typeof(PasswordOptions).GetProperties();
        var existing = new PasswordOptions();
        foreach (PropertyInfo setting in settings)
        {
            object? value = setting.GetValue(existing);
            setting.SetValue(existing, value is bool flag ? !flag : (int)value! + 5);
        }

        await using WebApplication app = await StartAsync(builder =>
        {
            builder.Services.Configure<IdentityOptions>(options => options.Password = existing);
            builder.AddExtendedPasswordRules(options => options.MaxLength = 64);
        });

        PasswordOptions password = GetPasswordOptions(app);
        settings.Should().NotBeEmpty();
        settings.Select(setting => setting.GetValue(password)).Should()
            .Equal(settings.Select(setting => setting.GetValue(existing)));
        password.Should().BeOfType<ExtendedPasswordOptions>().Which.MaxLength.Should().Be(64);
    }

    /// <summary>A setting that the app changes after the step applies, and the extended rules stay on.</summary>
    [Fact]
    public async Task Should_KeepTheExtendedRules_When_AppChangesASettingAfterTheStep()
    {
        await using WebApplication app = await StartAsync(builder =>
        {
            builder.AddExtendedPasswordRules(SetRules);
            builder.Services.Configure<IdentityOptions>(options => options.Password.RequiredLength = 20);
        });

        IdentityResult result = await CreateUserAsync(app, "aaaa");

        GetPasswordOptions(app).RequiredLength.Should().Be(20);
        result.Errors.Select(error => error.Code).Should().Contain("PasswordTooShort", TooManyRepeats);
    }

    /// <summary>The startup check covers a setting that the app changes after the step.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_NotStart_When_AppMakesASettingInvalidAfterTheStep(bool usePostConfigure)
    {
        Func<Task> act = () => StartAndStopAsync(builder =>
        {
            builder.AddExtendedPasswordRules(SetRules);
            Change(builder.Services, usePostConfigure, options => options.Password.RequiredLength = 65);
        });

        await act.Should().ThrowAsync<OptionsValidationException>().WithMessage("*MaxLength*RequiredLength*");
    }

    /// <summary>The app does not start when it replaces the extended settings with plain ones after the step.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_NotStart_When_AppReplacesTheSettingsWithPlainOnesAfterTheStep(bool usePostConfigure)
    {
        Func<Task> act = () => StartAndStopAsync(builder =>
        {
            builder.AddExtendedPasswordRules(SetRules);
            Change(builder.Services, usePostConfigure, options => options.Password = new PasswordOptions());
        });

        await act.Should().ThrowAsync<OptionsValidationException>().WithMessage("*AddExtendedPasswordRules*");
    }

    /// <summary>A second step adds to the settings of the first, and each broken rule is still reported once.</summary>
    [Fact]
    public async Task Should_ReportEachErrorOnce_When_StepIsUsedTwice()
    {
        await using WebApplication app = await StartAsync(builder => builder
            .AddExtendedPasswordRules(SetRules)
            .AddExtendedPasswordRules(options => options.MaxLength = 32));

        IdentityResult result = await CreateUserAsync(app, "aaaa");

        result.Errors.Should().ContainSingle(error => error.Code == TooManyRepeats);
        GetPasswordOptions(app).Should().BeOfType<ExtendedPasswordOptions>().Which.MaxLength.Should().Be(32);
    }

    /// <summary>An invalid setting is reported once when the step is used twice.</summary>
    [Fact]
    public async Task Should_ReportTheInvalidSettingOnce_When_StepIsUsedTwice()
    {
        Func<Task> act = () => StartAndStopAsync(builder => builder
            .AddExtendedPasswordRules(SetRules)
            .AddExtendedPasswordRules(options => options.MaxLength = 0));

        (await act.Should().ThrowAsync<OptionsValidationException>()).Which.Failures.Should().ContainSingle();
    }

    /// <summary>Identity options with a name of their own are not the step's concern.</summary>
    [Fact]
    public async Task Should_LeaveNamedOptionsAlone_When_StepIsUsed()
    {
        await using WebApplication app = await StartAsync(builder => builder.AddExtendedPasswordRules(SetRules));
        IOptionsMonitor<IdentityOptions> monitor = app.Services.GetRequiredService<IOptionsMonitor<IdentityOptions>>();

        PasswordOptions password = monitor.Get("other").Password;

        password.Should().BeOfType<PasswordOptions>();
    }

    /// <summary>The app's describer supplies the message, whether it is added before the step or after it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_UseTheMessageOfTheApp_When_DescriberIsAddedBeforeOrAfterTheStep(bool addBefore)
    {
        await using WebApplication app = await StartWithDescriberAsync<OwnDescriber>(addBefore);

        IdentityResult result = await CreateUserAsync(app, "aaaa");

        MessageOf(result).Should().Be("own message 3");
    }

    /// <summary>A describer without messages for the extended rules means the default ones, in either order.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_UseTheDefaultMessage_When_DescriberIsNotAnExtendedOne(bool addBefore)
    {
        await using WebApplication app = await StartWithDescriberAsync<PlainDescriber>(addBefore);

        IdentityResult result = await CreateUserAsync(app, "aaaa");

        MessageOf(result).Should().Be(DefaultMessage);
    }

    private static void SetRules(ExtendedPasswordOptions options)
    {
        options.RequiredLength = 8;
        options.MaxLength = 64;
        options.MaxConsecutiveChars = 3;
    }

    private static void Change(IServiceCollection services, bool usePostConfigure, Action<IdentityOptions> change)
    {
        if (usePostConfigure)
        {
            services.PostConfigure(change);
        }
        else
        {
            services.Configure(change);
        }
    }

    private static Task<WebApplication> StartWithDescriberAsync<TDescriber>(bool addBefore)
        where TDescriber : IdentityErrorDescriber
        => StartAsync(builder =>
        {
            if (addBefore)
            {
                builder.AddErrorDescriber<TDescriber>().AddExtendedPasswordRules(SetRules);
            }
            else
            {
                builder.AddExtendedPasswordRules(SetRules).AddErrorDescriber<TDescriber>();
            }
        });

    private static async Task StartAndStopAsync(Action<IdentityBuilder> configureIdentity)
    {
        await using WebApplication app = await StartAsync(configureIdentity);
    }

    private static Task<WebApplication> StartAsync(Action<IdentityBuilder> configureIdentity)
        => RazorPageHost.StartAsync(
            TestContext.Current.CancellationToken,
            services =>
            {
                services.AddSingleton<IUserStore<IdentityUser>>(new Mock<IUserPasswordStore<IdentityUser>>().Object);
                configureIdentity(services.AddIdentityCore<IdentityUser>());
            });

    private static PasswordOptions GetPasswordOptions(WebApplication app)
        => app.Services.GetRequiredService<IOptions<IdentityOptions>>().Value.Password;

    // Every password in this class breaks a rule, so no user is ever stored.
    private static async Task<IdentityResult> CreateUserAsync(WebApplication app, string password)
    {
        await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
        UserManager<IdentityUser> manager = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

        return await manager.CreateAsync(new IdentityUser("user"), password);
    }

    private static string MessageOf(IdentityResult result)
        => result.Errors.Single(error => error.Code == TooManyRepeats).Description;

    /// <summary>An app's describer with a message for the extended rules.</summary>
    private sealed class OwnDescriber : ExtendedIdentityErrorDescriber
    {
        /// <inheritdoc />
        public override IdentityError TooManyConsecutiveCharacters(int maxConsecutiveChars)
            => new() { Code = TooManyRepeats, Description = $"own message {maxConsecutiveChars}" };
    }

    /// <summary>An app's describer that knows only the messages of ASP.NET Core Identity.</summary>
    private sealed class PlainDescriber : IdentityErrorDescriber;
}
