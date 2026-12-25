using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests which keys of a published key set check a token (rows E-10 and E-12 of the plan's table). In every test, the
/// set also holds the good key <c>k1</c>, and its token is accepted first.
/// </summary>
public class PublishedKeySetTests
{
    /// <summary>Two keys for different algorithms under one ID are both left out, though the app allows both.</summary>
    [Fact(DisplayName = "E-10: refuses tokens of an ES384 and an ES512 key under one published ID")]
    public async Task Should_RefuseBothTokens_When_KeysOfTwoAlgorithmsShareAnId()
    {
        using ECDsa p384 = TestKeys.NewP384();
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(p384, "k2", "ES384"), TestKeys.Public(p521, "k2", "ES512")],
            [TestToken.Sign(p384, "k2"), TestToken.Sign(p521, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>A key that is listed twice is left out, though both entries are the same.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a key that is published twice")]
    public async Task Should_RefuseToken_When_KeyIsListedTwice()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384"), TestKeys.Public(key, "k2", "ES384")],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>An off-list key counts as a repeat, though it would be left out itself.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a key that shares its published ID with an off-list key")]
    public async Task Should_RefuseToken_When_OffListKeySharesTheId()
    {
        using ECDsa key = TestKeys.NewP384();
        using var offList = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384"), TestKeys.Public(offList, "k2", "ES256")],
            [TestToken.Sign(key, "k2"), TestToken.Sign(offList, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>A key for encryption counts as a repeat too.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a key that shares its published ID with a key for encryption")]
    public async Task Should_RefuseToken_When_EncryptionKeySharesTheId()
    {
        using ECDsa key = TestKeys.NewP384();
        JsonObject forEncryption = TestKeys.NewPublic(ECCurve.NamedCurves.nistP384, "k2", "ECDH-ES+A256KW").With("use", "enc");

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384"), forEncryption],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>An entry that cannot be read as a key counts as a repeat too.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a key that shares its published ID with an unreadable entry")]
    public async Task Should_RefuseToken_When_UnreadableEntrySharesTheId()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384"), new JsonObject { ["kty"] = 7, ["kid"] = "k2" }],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>IDs are compared with their letter case, so these two do not repeat.</summary>
    [Fact(DisplayName = "E-10: accepts tokens of two keys whose published IDs differ in letter case")]
    public async Task Should_AcceptBothTokens_When_IdsDifferInLetterCase()
    {
        using ECDsa lower = TestKeys.NewP384();
        using ECDsa upper = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(lower, "k2", "ES384"), TestKeys.Public(upper, "K2", "ES384")],
            [TestToken.Sign(lower, "k2"), TestToken.Sign(upper, "K2")]);

        results.Should().AllSatisfy(result => result.IsValid.Should().BeTrue());
    }

    /// <summary>A key that could not be used is left out, and does no harm to the key beside it.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a published key that could not be used")]
    public async Task Should_RefuseToken_When_PublishedKeyIsOffTheList()
    {
        using var offList = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(offList, "k2", "ES256")],
            [TestToken.Sign(offList, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>A key whose private part was published no longer proves who signed a token.</summary>
    [Fact(DisplayName = "E-10: refuses the token of a key that is published with its private part")]
    public async Task Should_RefuseToken_When_PublishedKeyHoldsItsPrivatePart()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Private(key, "k2", "ES384")],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>Published keys without an ID are left out. They repeat nothing, so the good key still counts.</summary>
    [Fact(DisplayName = "E-12: refuses the token of a published key without an ID")]
    public async Task Should_RefuseToken_When_PublishedKeyHasNoId()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, null, "ES384"), TestKeys.NewPublic(null)],
            [TestToken.Sign(key, null)]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>Published keys with an empty ID are left out, and repeat nothing.</summary>
    [Fact(DisplayName = "E-12: refuses the token of a published key with an empty ID")]
    public async Task Should_RefuseToken_When_PublishedIdIsEmpty()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "", "ES384"), TestKeys.NewPublic("")],
            [TestToken.Sign(key, "")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>A key whose ID is a number is left out, whichever way the token writes that number.</summary>
    [Fact(DisplayName = "E-12: refuses the token of a published key whose ID is not text")]
    public async Task Should_RefuseToken_When_PublishedIdIsNotText()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, null, "ES384").With("kid", 5)],
            [TestToken.Sign(key, 5), TestToken.Sign(key, "5")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>An ID that is not text repeats nothing, so the key with the same ID as text still counts.</summary>
    [Fact(DisplayName = "E-12: accepts the token of a key whose ID another published key has as a number")]
    public async Task Should_AcceptToken_When_OtherKeyHasTheIdAsANumber()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "5", "ES384"), TestKeys.NewPublic(null).With("kid", 5)],
            [TestToken.Sign(key, "5")]);

        results.Should().AllSatisfy(result => result.IsValid.Should().BeTrue());
    }

    /// <summary>A key that its issuer did not publish for checking signatures is left out.</summary>
    [Fact(DisplayName = "E-12: refuses the token of a published key whose key_ops leave out verify")]
    public async Task Should_RefuseToken_When_KeyOpsLeaveOutVerify()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384").With("key_ops", new JsonArray("sign"))],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>A key that is left out for its <c>key_ops</c> still makes its ID repeat.</summary>
    [Fact(DisplayName = "E-12: refuses the token of a key that shares its ID with a key left out for its key_ops")]
    public async Task Should_RefuseToken_When_KeyLeftOutForKeyOpsSharesTheId()
    {
        using ECDsa key = TestKeys.NewP384();

        IReadOnlyList<TokenCheckResult> results = await CheckBesideGoodKeyAsync(
            [TestKeys.Public(key, "k2", "ES384"), TestKeys.NewPublic("k2").With("key_ops", new JsonArray("sign"))],
            [TestToken.Sign(key, "k2")]);

        results.Should().AllSatisfy(ShouldBeRefused);
    }

    /// <summary>Publishes the keys beside <c>k1</c>, shows that the token of <c>k1</c> is accepted, and checks the tokens.</summary>
    private static async Task<IReadOnlyList<TokenCheckResult>> CheckBesideGoodKeyAsync(JsonObject[] keys, string[] tokens)
    {
        using ECDsa good = TestKeys.NewP384();
        using var issuer = new PublishedIssuer([TestKeys.Public(good, "k1", "ES384"), .. keys]);
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                AllowES512 = true,
                BackchannelHttpHandler = issuer,
            },
            new TestClock(TestClock.s_noon));

        TokenCheckResult control = await validator.CheckAsync(
            TestToken.Sign(good, "k1"),
            TestContext.Current.CancellationToken);
        control.IsValid.Should().BeTrue("the token of the good key k1 is accepted");

        var results = new List<TokenCheckResult>();
        foreach (string token in tokens)
        {
            results.Add(await validator.CheckAsync(token, TestContext.Current.CancellationToken));
        }

        return results;
    }

    private static void ShouldBeRefused(TokenCheckResult result)
    {
        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
        result.Error.Should().NotBeNullOrWhiteSpace();
    }
}
