using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;
#region example: password-rules
using Microsoft.AspNetCore.Identity;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>password-rules</c>.</summary>
[Trait("AC", "AC-60")]
public class PasswordRulesTests
{
    /// <summary>The app of the example starts, and names the rule that a password breaks.</summary>
    [Fact(DisplayName = "AC-60 readme example password-rules: refuses a password for each rule that it breaks")]
    public async Task Should_NameTheBrokenRule_When_TheExampleRuns()
    {
        string[] args = [];

        #region example: password-rules
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

        // Add the rules to the app's own Identity setup, next to its user store.
        builder.Services.AddIdentityCore<IdentityUser>()
            .AddExtendedPasswordRules(options =>
            {
                options.RequiredLength = 15;
                options.MaxLength = 128;
                options.MaxConsecutiveChars = 3;
            });
        #endregion

        ExampleApp.Attach(builder);
        builder.Services.AddSingleton<IUserStore<IdentityUser>>(new Mock<IUserPasswordStore<IdentityUser>>().Object);
        await using WebApplication app = builder.Build();
        await app.StartAsync(TestContext.Current.CancellationToken);
        string tooLong = string.Concat(Enumerable.Repeat("Aa1-", 33));
        (await FindErrorsAsync(app, "Correct-Horse-7-Battery")).Should().BeEmpty();
        (await FindErrorsAsync(app, "Correct-Horse7")).Should().Equal("PasswordTooShort");
        (await FindErrorsAsync(app, "Correct-Hoooorse-7-Battery")).Should().Equal("TooManyConsecutiveCharacters");
        (await FindErrorsAsync(app, tooLong)).Should().Equal("PasswordTooLong");
    }

    private static async Task<IReadOnlyList<string>> FindErrorsAsync(WebApplication app, string password)
    {
        await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
        UserManager<IdentityUser> manager = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var errors = new List<string>();
        foreach (IPasswordValidator<IdentityUser> validator in manager.PasswordValidators)
        {
            IdentityResult result = await validator.ValidateAsync(manager, new IdentityUser("user"), password);
            errors.AddRange(result.Errors.Select(error => error.Code));
        }

        return errors;
    }
}
