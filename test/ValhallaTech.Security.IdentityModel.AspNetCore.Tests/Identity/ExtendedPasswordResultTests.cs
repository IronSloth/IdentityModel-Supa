using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using ValhallaTech.Security.IdentityModel.AspNetCore.Identity;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests.Identity;

/// <summary>Checks that every password a person can type gets a result from the extended rules, and never an exception.</summary>
public class ExtendedPasswordResultTests
{
    private const string TooLong = "PasswordTooLong";
    private const string TooManyRepeats = "TooManyConsecutiveCharacters";

    /// <summary>The passwords to check with a maximum length of 64 and a maximum repeat count of 3.</summary>
    public static IEnumerable<TheoryDataRow<string, string[]>> LimitedPasswords =>
    [
        Row("AC-50: accepts an empty password", "", []),
        Row("AC-50: accepts 2 spaces", new string(' ', 2), []),
        Row("AC-50: rejects 4 spaces", new string(' ', 4), [TooManyRepeats]),
        Row("AC-50: rejects 65 spaces", new string(' ', 65), [TooLong, TooManyRepeats]),
        Row("AC-50: accepts aaa", "aaa", []),
        Row("AC-50: rejects aaaa", "aaaa", [TooManyRepeats]),
        Row("AC-50: accepts aAaA", "aAaA", []),
        Row("AC-50: accepts 64 characters without repeats", WithoutRepeats(64), []),
        Row("AC-50: rejects 65 characters without repeats", WithoutRepeats(65), [TooLong]),
        Row("AC-50: rejects 10000 characters without repeats", WithoutRepeats(10_000), [TooLong]),
    ];

    /// <summary>The passwords to check with no value for both limits.</summary>
    public static IEnumerable<TheoryDataRow<string, string[]>> UnlimitedPasswords =>
    [
        Row("AC-50: accepts aaaaaaaa with no value for both limits", "aaaaaaaa", []),
        Row("AC-50: accepts 10000 characters with no value for both limits", WithoutRepeats(10_000), []),
    ];

    /// <summary>With both limits set, each password gets its result from the validator and when a user is created.</summary>
    [Theory]
    [Trait("AC", "AC-50")]
    [MemberData(nameof(LimitedPasswords))]
    public Task Should_GiveTheListedResult_When_LimitsAreSet(string password, string[] expectedCodes)
        => AssertResultAsync(
            new ExtendedPasswordOptions { MaxLength = 64, MaxConsecutiveChars = 3 },
            password,
            expectedCodes);

    /// <summary>With no limit set, long and repetitive passwords pass.</summary>
    [Theory]
    [Trait("AC", "AC-50")]
    [MemberData(nameof(UnlimitedPasswords))]
    public Task Should_GiveTheListedResult_When_LimitsHaveNoValue(string password, string[] expectedCodes)
        => AssertResultAsync(new ExtendedPasswordOptions(), password, expectedCodes);

    private static async Task AssertResultAsync(PasswordOptions options, string password, string[] expectedCodes)
    {
        var validator = new ExtendedPasswordValidator<IdentityUser>();
        using UserManager<IdentityUser> manager = CreateUserManager(options, validator);
        Func<Task<IdentityResult>> check = () => validator.ValidateAsync(manager, new IdentityUser("user"), password);
        Func<Task<IdentityResult>> create = () => manager.CreateAsync(new IdentityUser("user"), password);

        IdentityResult checkedResult = (await check.Should().NotThrowAsync()).Which;
        checkedResult.Succeeded.Should().Be(expectedCodes.Length == 0);
        checkedResult.Errors.Select(error => error.Code).Should().BeEquivalentTo(expectedCodes);

        // ASP.NET Core Identity's own rules, such as the required length, add codes that this test does not cover.
        IdentityResult createdResult = (await create.Should().NotThrowAsync()).Which;
        createdResult.Errors.Select(error => error.Code).Where(code => code is TooLong or TooManyRepeats)
            .Should().BeEquivalentTo(expectedCodes);
    }

    // The same password validators as an app that adds the extended one to ASP.NET Core Identity.
    private static UserManager<IdentityUser> CreateUserManager(
        PasswordOptions options,
        ExtendedPasswordValidator<IdentityUser> validator)
    {
        var store = new Mock<IUserPasswordStore<IdentityUser>>();
        store.Setup(x => x.CreateAsync(It.IsAny<IdentityUser>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(IdentityResult.Success);

        return new UserManager<IdentityUser>(
            store.Object,
            Options.Create(new IdentityOptions { Password = options }),
            new PasswordHasher<IdentityUser>(),
            [],
            [new PasswordValidator<IdentityUser>(), validator],
            new UpperInvariantLookupNormalizer(),
            new IdentityErrorDescriber(),
            new Mock<IServiceProvider>().Object,
            NullLogger<UserManager<IdentityUser>>.Instance);
    }

    // "Without repeats" means that no two neighboring characters are equal.
    private static string WithoutRepeats(int length)
        => string.Concat(Enumerable.Range(0, length).Select(index => "Ab1!"[index % 4]));

    // An empty label keeps the arguments out of the test's name.
    private static TheoryDataRow<string, string[]> Row(string displayName, string password, string[] expectedCodes)
        => new(password, expectedCodes) { TestDisplayName = displayName, Label = "" };
}
