using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Dpop;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// What <see cref="DPoPProofStep"/> relies on in <c>Microsoft.IdentityModel.Dpop</c> itself. A new version that works
/// differently fails here. One test changes the factory that the whole process shares, so nothing else runs beside it.
/// </summary>
[Collection(nameof(DPoPProofStepTests))]
public sealed class DPoPPackageTests : IDisposable
{
    private readonly ProofScenario _scenario = new();

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>
    /// The oldest accepted proof is as old as the lifetime and the clock difference together. The newest is ahead by the
    /// clock difference alone.
    /// </summary>
    [Theory(DisplayName = "DPoP package: limits the age of a proof")]
    [InlineData(61_000, true, Label = "61 seconds ago is accepted")]
    [InlineData(61_001, false, Label = "just over 61 seconds ago is refused")]
    [InlineData(-60_000, true, Label = "60 seconds ahead is accepted")]
    [InlineData(-60_001, false, Label = "just over 60 seconds ahead is refused")]
    public async Task Should_AddTheClockDifference_When_TheAgeIsChecked(int ageInMilliseconds, bool isValid)
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);
        _scenario.Clock.Now += TimeSpan.FromMilliseconds(ageInMilliseconds);

        DpopValidationResult result = await ValidateAsync(token, proof, _scenario.NewStep().PackageSettings);

        result.IsValid.Should().Be(isValid);
    }

    /// <summary>The smallest lifetime is 1 second, so the package alone cannot stop at 60.</summary>
    [Fact(DisplayName = "DPoP package: has no lifetime below 1 second")]
    public void Should_Throw_When_TheLifetimeIsZero()
    {
        Func<DpopValidationOptions> act = () => new DpopValidationOptions { MaxLifetimeInSeconds = 0 };

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    /// <summary>The letter case of <c>typ</c> and <c>htm</c> does not count.</summary>
    [Fact(DisplayName = "DPoP package: compares typ and htm without letter case")]
    public async Task Should_AcceptTheProof_When_LetterCaseDiffers()
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token)
            .WithHeader("typ", "DPoP+JWT")
            .WithClaim("htm", "get")
            .SignedBy(_scenario.Caller);

        DpopValidationResult result = await ValidateAsync(token, proof, _scenario.NewStep().PackageSettings);

        result.IsValid.Should().BeTrue();
    }

    /// <summary>The package wants to know who remembers proofs, and reports the error of a cache as a failed proof.</summary>
    [Theory(DisplayName = "DPoP package: refuses a good proof when")]
    [InlineData(false, "ReplayProtectionNotConfigured", Label = "nothing remembers proofs")]
    [InlineData(true, "UnexpectedError", Label = "its replay cache throws")]
    public async Task Should_RefuseTheProof_When_ReplayCannotBeChecked(bool hasCache, string failure)
    {
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);
        DpopValidationOptions settings = _scenario.NewStep().PackageSettings;
        settings.ReplayProtectionHandledExternally = false;
        settings.JtiReplayCache = hasCache ? new BrokenCache() : null;

        DpopValidationResult result = await ValidateAsync(token, proof, settings);

        result.IsValid.Should().BeFalse();
        result.Error.FailureType.Name.Should().Be(failure);
        result.ErrorCode.Should().Be("invalid_token", "the package has no code of its own for a wrong proof");
    }

    /// <summary>The package asks the shared factory for a new verifier for every proof, also with the same key.</summary>
    [Fact(DisplayName = "DPoP package: verifies each proof with the shared crypto factory and caches nothing")]
    public async Task Should_AskTheSharedFactory_When_EachProofIsVerified()
    {
        DpopValidationOptions settings = _scenario.NewStep().PackageSettings;
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).SignedBy(_scenario.Caller);
        CryptoProviderFactory original = CryptoProviderFactory.Default;
        var counting = new CountingFactory();
        List<bool> results = [];
        try
        {
            CryptoProviderFactory.Default = counting;
            results.Add((await ValidateAsync(token, proof, settings)).IsValid);
            results.Add((await ValidateAsync(token, proof, settings)).IsValid);
        }
        finally
        {
            CryptoProviderFactory.Default = original;
        }

        results.Should().Equal(true, true);
        counting.CacheChoices.Should().Equal(false, false);
    }

    private static Task<DpopValidationResult> ValidateAsync(string token, string proof, DpopValidationOptions settings) =>
        new DpopProofValidator().ValidateAsync(
            proof,
            "GET",
            new Uri("https://api.test/me"),
            token,
            new JsonWebToken(token).GetPayloadValue<Dictionary<string, string>>("cnf")["jkt"],
            settings,
            TestContext.Current.CancellationToken);

    /// <summary>A cache that cannot be reached.</summary>
    private sealed class BrokenCache : IJtiReplayCache
    {
        public Task<bool> TryAddAsync(string jti, DateTimeOffset expiration, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("no cache");
    }

    /// <summary>Works like the original factory, and notes for each new verifier whether it may be cached.</summary>
    private sealed class CountingFactory : CryptoProviderFactory
    {
        public List<bool> CacheChoices { get; } = [];

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm, bool cacheProvider)
        {
            CacheChoices.Add(cacheProvider);

            return base.CreateForVerifying(key, algorithm, cacheProvider);
        }
    }
}
