using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-2 and AC-3: ES512 and ML-DSA need their named choice, and ML-DSA needs a platform that supports it.</summary>
public class AlgorithmChoiceTests
{
    private static readonly string[] s_algorithms = ["ES512", "ML-DSA-65", "ML-DSA-87"];
    private static readonly string[] s_mlDsaAlgorithms = ["ML-DSA-65", "ML-DSA-87"];

    /// <summary>One case per algorithm.</summary>
    public static IEnumerable<TheoryDataRow<string>> MakingWithoutChoice =>
        TestRows.Once("AC-2 making without its choice", s_algorithms);

    /// <summary>One case per algorithm and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> CheckingWithoutChoice =>
        TestRows.ForBothRoutes("AC-2 checking with and without its choice", s_algorithms);

    /// <summary>One case per algorithm. These are not rows of AC-2.</summary>
    public static IEnumerable<TheoryDataRow<string>> MakingWithTheOtherChoice =>
        TestRows.Once("AC-2 making with only the other choice", s_algorithms);

    /// <summary>One case per algorithm and route. These are not rows of AC-2.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> CheckingWithTheOtherChoice =>
        TestRows.ForBothRoutes("AC-2 checking with only the other choice", s_algorithms);

    /// <summary>One case per algorithm.</summary>
    public static IEnumerable<TheoryDataRow<string>> MakingWithoutSupport =>
        TestRows.Once("AC-3 making without platform support", s_mlDsaAlgorithms);

    /// <summary>One case per algorithm and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> CheckingWithoutSupport =>
        TestRows.ForBothRoutes("AC-3 checking without platform support", s_mlDsaAlgorithms);

    /// <summary>Without the named choice, no token is made, and the error names the algorithm.</summary>
    [Theory]
    [MemberData(nameof(MakingWithoutChoice))]
    [Trait("AC", "AC-2")]
    public async Task Should_ThrowNamingTheAlgorithm_When_MakingWithoutTheChoice(string algorithm)
    {
        using var key = TestKey.Create("other", algorithm);
        using var signingKey = key.ToSigningKey();

        Func<Task> act = () => MakeAsync(new TokenCreatorOptions
        {
            Issuer = TokenScenario.Issuer,
            SigningKey = signingKey,
        });

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain(algorithm);
    }

    /// <summary>The same token is refused without the named choice, and accepted with it.</summary>
    [Theory]
    [MemberData(nameof(CheckingWithoutChoice))]
    [Trait("AC", "AC-2")]
    public async Task Should_AcceptOnlyWithTheChoice_When_Checking(string algorithm, Route route)
    {
        await using var scenario = new TokenScenario();
        var tokens = new Dictionary<string, string>();
        foreach (string published in s_algorithms)
        {
            TestKey key = scenario.PublishKey(TokenScenario.Issuer, $"key-{published}", published);
            tokens[published] = scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key);
        }

        TokenChecker withoutChoice = await scenario.StartAsync(route);
        await withoutChoice.ShouldRefuseAsync(tokens[algorithm], $"{algorithm} without its choice");

        TokenChecker withChoice = await scenario.StartAsync(route, options =>
        {
            options.AllowES512 = algorithm is "ES512";
            options.AllowMLDsa = algorithm is not "ES512";
        });
        await withChoice.ShouldAcceptAsync(tokens[algorithm], $"{algorithm} with its choice");
    }

    /// <summary>The choice of ES512 does not allow ML-DSA, and the other way round, when a token is made.</summary>
    [Theory]
    [MemberData(nameof(MakingWithTheOtherChoice))]
    [Trait("AC", "AC-2")]
    public async Task Should_ThrowNamingTheAlgorithm_When_MakingWithOnlyTheOtherChoice(string algorithm)
    {
        using var key = TestKey.Create("other", algorithm);
        using var signingKey = key.ToSigningKey();

        Func<Task> act = () => MakeAsync(new TokenCreatorOptions
        {
            Issuer = TokenScenario.Issuer,
            SigningKey = signingKey,
            AllowES512 = algorithm is not "ES512",
            AllowMLDsa = algorithm is "ES512",
        });

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain(algorithm);
    }

    /// <summary>The choice of ES512 does not allow ML-DSA, and the other way round, when a token is checked.</summary>
    [Theory]
    [MemberData(nameof(CheckingWithTheOtherChoice))]
    [Trait("AC", "AC-2")]
    public async Task Should_RefuseTheToken_When_CheckingWithOnlyTheOtherChoice(string algorithm, Route route)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(TokenScenario.Issuer, "other", algorithm);
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.AllowES512 = algorithm is not "ES512";
            options.AllowMLDsa = algorithm is "ES512";
        });

        await checker.ShouldRefuseAsync(
            scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key),
            $"{algorithm} with only the other choice");
    }

    /// <summary>On a platform without ML-DSA, no token is made, and the error says why.</summary>
    [Theory]
    [MemberData(nameof(MakingWithoutSupport))]
    [Trait("AC", "AC-3")]
    public async Task Should_ThrowNotSupported_When_MakingWithoutPlatformSupport(string algorithm)
    {
        using var key = TestKey.Create("other", algorithm);
        using var signingKey = key.ToSigningKey();

        Func<Task> act = () => MakeAsync(new TokenCreatorOptions
        {
            Issuer = TokenScenario.Issuer,
            SigningKey = signingKey,
            AllowMLDsa = true,
            MLDsaIsSupported = false,
        });

        (await act.Should().ThrowAsync<Exception>()).Which.Message.Should().Contain(algorithm).And.Contain("not supported");
    }

    /// <summary>On a platform without ML-DSA, its tokens are refused, and the issuer's other key still works.</summary>
    [Theory]
    [MemberData(nameof(CheckingWithoutSupport))]
    [Trait("AC", "AC-3")]
    public async Task Should_RefuseMLDsa_When_CheckingWithoutPlatformSupport(string algorithm, Route route)
    {
        await using var scenario = new TokenScenario();
        TestKey key = scenario.PublishKey(TokenScenario.Issuer, "ml-dsa", algorithm);
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.AllowMLDsa = true;
            options.MLDsaIsSupported = false;
        });

        await checker.ShouldRefuseAsync(
            scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key),
            $"{algorithm} on a platform without it");
    }

    private static Task<string> MakeAsync(TokenCreatorOptions options)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        return new TokenCreator(options).CreateSignedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            cancellationToken);
    }
}
