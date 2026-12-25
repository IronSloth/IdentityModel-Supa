using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Checks the extended password rules in an app, through its <c>UserManager</c> and a rendered page.</summary>
public class ExtendedPasswordRulesTests
{
    private const string TooLong = "PasswordTooLong";
    private const string TooManyRepeats = "TooManyConsecutiveCharacters";

    // 65 characters. No two neighboring characters are equal, and ASP.NET Core Identity's own rules all pass.
    private static readonly string s_longPassword = string.Concat(Enumerable.Repeat("Ab1!", 16)) + "A";

    /// <summary>The two messages of an app that does not replace them.</summary>
    public static IEnumerable<TheoryDataRow<string, string, string>> DefaultMessages =>
    [
        MessageRow(
            "AC-51: default message of PasswordTooLong",
            s_longPassword,
            TooLong,
            "Passwords must be no longer than 64 characters."),
        MessageRow(
            "AC-51: default message of TooManyConsecutiveCharacters",
            "aaaa",
            TooManyRepeats,
            "Passwords must not contain more than 3 identical characters in a row."),
    ];

    /// <summary>The two messages of an app that replaces them.</summary>
    public static IEnumerable<TheoryDataRow<string, string, string>> ReplacedMessages =>
    [
        MessageRow(
            "AC-51: replaced message of PasswordTooLong",
            s_longPassword,
            TooLong,
            "Le mot de passe ne doit pas dépasser 64 caractères."),
        MessageRow(
            "AC-51: replaced message of TooManyConsecutiveCharacters",
            "aaaa",
            TooManyRepeats,
            "Le mot de passe ne doit pas contenir plus de 3 caractères identiques à la suite."),
    ];

    /// <summary>The five invalid settings, with the names that the message must contain.</summary>
    /// <param name="testName">The start of each row's name, which says what is tested.</param>
    public static IEnumerable<TheoryDataRow<int, int?, int?, string[]>> InvalidSettings(string testName) =>
    [
        InvalidRow($"{testName} MaxLength 0", 6, 0, null, "MaxLength"),
        InvalidRow($"{testName} MaxLength -1", 6, -1, null, "MaxLength"),
        InvalidRow($"{testName} MaxConsecutiveChars 0", 6, null, 0, "MaxConsecutiveChars"),
        InvalidRow($"{testName} MaxConsecutiveChars -1", 6, null, -1, "MaxConsecutiveChars"),
        InvalidRow($"{testName} MaxLength 10 below RequiredLength 12", 12, 10, null, "MaxLength", "RequiredLength"),
    ];

    /// <summary>The one step makes the app's user manager apply the maximum length.</summary>
    [Fact(DisplayName = "AC-48: the one step turns on the check")]
    [Trait("AC", "AC-48")]
    public async Task Should_ReportPasswordTooLong_When_OneStepIsUsed()
    {
        await using WebApplication app = await StartWithOneStepAsync(SetAllRules);

        IdentityResult result = await CreateUserAsync(app, s_longPassword);

        result.Errors.Select(error => error.Code).Should().Contain(TooLong);
    }

    /// <summary>The one step makes the form tag show every rule to the browser.</summary>
    [Fact(DisplayName = "AC-48: the one step turns on the rules in the form tag")]
    [Trait("AC", "AC-48")]
    public async Task Should_RenderEveryRule_When_OneStepIsUsed()
    {
        await using WebApplication app = await StartWithOneStepAsync(SetAllRules);

        string html = await GetFormAsync(app);

        // This field has no length rule of its own, so its lengths can come only from the password settings.
        XElement input = FindById(html, "TypedPassword");
        input.Name.LocalName.Should().Be("input");
        input.Attributes().ToDictionary(attribute => attribute.Name.LocalName, attribute => attribute.Value)
            .Should().Contain(new Dictionary<string, string>
            {
                ["type"] = "password",
                ["autocomplete"] = "new-password",
                ["minlength"] = "8",
                ["maxlength"] = "64",
                ["passwordrules"] = "minlength: 8; required: lower; required: upper; required: digit; "
                    + "required: special; maxlength: 64; max-consecutive: 3;",
            });
    }

    /// <summary>With an invalid setting in the one step, the app does not start, and the error names the setting.</summary>
    [Theory]
    [Trait("AC", "AC-49")]
    [MemberData(nameof(InvalidSettings), "AC-49: the app does not start with")]
    public async Task Should_NotStart_When_OneStepHasAnInvalidSetting(
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars,
        string[] names)
    {
        Func<Task> act = async () =>
        {
            await using WebApplication app = await StartWithOneStepAsync(
                options => SetRules(options, requiredLength, maxLength, maxConsecutiveChars));
        };

        await AssertThrowsWithNamesAsync(act, names);
    }

    /// <summary>With an invalid setting in ASP.NET Core Identity's own steps, the check throws and names the setting.</summary>
    [Theory]
    [Trait("AC", "AC-49")]
    [MemberData(nameof(InvalidSettings), "AC-49: the check refuses")]
    public async Task Should_ThrowFromTheCheck_When_IdentityStepsHaveAnInvalidSetting(
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars,
        string[] names)
    {
        await using WebApplication app = await StartWithIdentityStepsAsync(
            options => SetRules(options, requiredLength, maxLength, maxConsecutiveChars));
        Func<Task> act = () => CreateUserAsync(app, "Valid-Password-1");

        await AssertThrowsWithNamesAsync(act, names);
    }

    /// <summary>With an invalid setting in ASP.NET Core Identity's own steps, the form tag throws and names the setting.</summary>
    [Theory]
    [Trait("AC", "AC-49")]
    [MemberData(nameof(InvalidSettings), "AC-49: the form tag refuses")]
    public async Task Should_ThrowFromTheFormTag_When_IdentityStepsHaveAnInvalidSetting(
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars,
        string[] names)
    {
        await using WebApplication app = await StartWithIdentityStepsAsync(
            options => SetRules(options, requiredLength, maxLength, maxConsecutiveChars));
        Func<Task> act = () => GetFormAsync(app);

        await AssertThrowsWithNamesAsync(act, names);
    }

    /// <summary>A maximum length that equals the required length is valid.</summary>
    [Fact(DisplayName = "AC-49: the app starts when MaxLength equals RequiredLength")]
    [Trait("AC", "AC-49")]
    public Task Should_Start_When_MaxLengthEqualsRequiredLength()
        => AssertStartsAsync(options => SetRules(options, 12, 12, null));

    /// <summary>No value for both limits is valid.</summary>
    [Fact(DisplayName = "AC-49: the app starts with no value for both limits")]
    [Trait("AC", "AC-49")]
    public Task Should_Start_When_BothLimitsHaveNoValue()
        => AssertStartsAsync(options => SetRules(options, 12, null, null));

    /// <summary>A form post with a blank field, which MVC binds to null, gets the result of an empty password.</summary>
    [Fact(DisplayName = "AC-50: a blank form field gives a validation result")]
    [Trait("AC", "AC-50")]
    public async Task Should_GiveTheResultOfAnEmptyPassword_When_FormFieldIsBlank()
    {
        await using WebApplication app = await StartWithIdentityStepsAsync(SetAllRules);
        Func<Task<string>> act = () => PostPasswordAsync(app, "");

        string html = (await act.Should().NotThrowAsync()).Which;

        FindById(html, "bound-to-null").Value.Should().Be("yes", "the test is about a password that is null");
        FindById(html, "result").Value.Should().StartWith("Failed : PasswordTooShort", "ASP.NET Core Identity refuses it")
            .And.NotContainAny(TooLong, TooManyRepeats);
    }

    /// <summary>The default messages read like those of ASP.NET Core Identity.</summary>
    [Theory]
    [Trait("AC", "AC-51")]
    [MemberData(nameof(DefaultMessages))]
    public async Task Should_GiveTheDefaultMessage_When_AppReplacesNone(string password, string code, string description)
    {
        await using WebApplication app = await StartWithOneStepAsync(SetAllRules);

        IdentityResult result = await CreateUserAsync(app, password);

        DescriptionsOf(result, code).Should().Equal(description);
    }

    /// <summary>An app replaces the messages with a describer of its own, and the codes stay the same.</summary>
    [Theory]
    [Trait("AC", "AC-51")]
    [MemberData(nameof(ReplacedMessages))]
    public async Task Should_GiveTheReplacedMessage_When_AppAddsItsDescriber(
        string password,
        string code,
        string description)
    {
        await using WebApplication app = await StartWithOneStepAsync(
            SetAllRules,
            builder => builder.AddErrorDescriber<FrenchPasswordErrorDescriber>());

        IdentityResult result = await CreateUserAsync(app, password);

        DescriptionsOf(result, code).Should().Equal(description);
    }

    private static void SetAllRules(ExtendedPasswordOptions options) => SetRules(options, 8, 64, 3);

    private static void SetRules(
        ExtendedPasswordOptions options,
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars)
    {
        options.RequiredLength = requiredLength;
        options.MaxLength = maxLength;
        options.MaxConsecutiveChars = maxConsecutiveChars;
    }

    private static Task<WebApplication> StartWithOneStepAsync(
        Action<ExtendedPasswordOptions> configure,
        Action<IdentityBuilder>? configureIdentity = null)
        => StartAsync(builder =>
        {
            builder.AddExtendedPasswordRules(configure);
            configureIdentity?.Invoke(builder);
        });

    // ASP.NET Core Identity's own two steps: set the extended options, then add the extended validator.
    private static Task<WebApplication> StartWithIdentityStepsAsync(Action<ExtendedPasswordOptions> configure)
        => StartAsync(builder =>
        {
            var password = new ExtendedPasswordOptions();
            configure(password);
            builder.Services.Configure<IdentityOptions>(options => options.Password = password);
            builder.AddPasswordValidator<ExtendedPasswordValidator<IdentityUser>>();
        });

    private static Task<WebApplication> StartAsync(Action<IdentityBuilder> configureIdentity)
        => RazorPageHost.StartAsync(
            TestContext.Current.CancellationToken,
            services =>
            {
                services.AddSingleton<IUserStore<IdentityUser>>(CreateUserStore());
                configureIdentity(services.AddIdentityCore<IdentityUser>());
            });

    // Accepts every user and keeps none.
    private static IUserPasswordStore<IdentityUser> CreateUserStore()
    {
        var store = new Mock<IUserPasswordStore<IdentityUser>>();
        store.Setup(x => x.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(IdentityResult.Success);
        store.Setup(x => x.GetUserNameAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync("user");

        return store.Object;
    }

    private static async Task<IdentityResult> CreateUserAsync(WebApplication app, string password)
    {
        await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
        UserManager<IdentityUser> manager = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

        return await manager.CreateAsync(new IdentityUser("user"), password);
    }

    private static async Task<string> GetFormAsync(WebApplication app)
    {
        using HttpClient client = app.GetTestClient();

        return await client.GetStringAsync("/NewPassword", TestContext.Current.CancellationToken);
    }

    private static async Task<string> PostPasswordAsync(WebApplication app, string password)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using HttpClient client = app.GetTestClient();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["Password"] = password });

        using HttpResponseMessage response = await client.PostAsync("/PasswordCheck", form, cancellationToken);
        response.EnsureSuccessStatusCode();

        return await response.Content.ReadAsStringAsync(cancellationToken);
    }

    private static async Task AssertStartsAsync(Action<ExtendedPasswordOptions> configure)
    {
        Func<Task> act = async () =>
        {
            await using WebApplication app = await StartWithOneStepAsync(configure);
        };

        await act.Should().NotThrowAsync();
    }

    // The names may be in the message of the exception itself, or in that of an inner one.
    private static async Task AssertThrowsWithNamesAsync(Func<Task> act, string[] names)
    {
        Exception thrown = (await act.Should().ThrowAsync<Exception>()).Which;

        var messages = new List<string>();
        for (Exception? exception = thrown; exception is not null; exception = exception.InnerException)
        {
            messages.Add(exception.Message);
        }

        messages.Should().Contain(message => names.All(name => message.Contains(name, StringComparison.Ordinal)));
    }

    private static IEnumerable<string> DescriptionsOf(IdentityResult result, string code)
        => result.Errors.Where(error => error.Code == code).Select(error => error.Description);

    private static XElement FindById(string html, string id)
        => XDocument.Parse(html).Descendants().Single(element => element.Attribute("id")?.Value == id);

    // An empty label keeps the arguments out of the test's name.
    private static TheoryDataRow<string, string, string> MessageRow(
        string displayName,
        string password,
        string code,
        string description)
        => new(password, code, description) { TestDisplayName = displayName, Label = "" };

    private static TheoryDataRow<int, int?, int?, string[]> InvalidRow(
        string displayName,
        int requiredLength,
        int? maxLength,
        int? maxConsecutiveChars,
        params string[] names)
        => new(requiredLength, maxLength, maxConsecutiveChars, names) { TestDisplayName = displayName, Label = "" };

    /// <summary>An app's own describer, which says the messages of the extended rules in French.</summary>
    private sealed class FrenchPasswordErrorDescriber : ExtendedIdentityErrorDescriber
    {
        /// <inheritdoc />
        public override IdentityError PasswordTooLong(int maxLength) => new()
        {
            Code = TooLong,
            Description = $"Le mot de passe ne doit pas dépasser {maxLength} caractères.",
        };

        /// <inheritdoc />
        public override IdentityError TooManyConsecutiveCharacters(int maxConsecutiveChars) => new()
        {
            Code = TooManyRepeats,
            Description =
                $"Le mot de passe ne doit pas contenir plus de {maxConsecutiveChars} caractères identiques à la suite.",
        };
    }
}
