using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests that no token is made that every check would refuse for its length.</summary>
public sealed class TokenLengthTests : IDisposable
{
    private const int LongestToken = 250_000;

    private readonly SigningKey _signingKey = SigningKey.Generate("ES384");
    private readonly DecryptionKey _decryptionKey = DecryptionKey.Generate();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The longest token that is made has exactly the length that a check still accepts.</summary>
    [Fact(DisplayName = "TokenCreator: makes a signed token of 250000 characters and no longer one")]
    public async Task Should_RefuseTheToken_When_ItHasMoreCharactersThanACheckAccepts()
    {
        // Base64url writes 3 bytes of a claim as 4 characters. The search starts with a claim that is a little too short.
        int charactersLeft = LongestToken - (await MakeAsync(claimLength: 0)).Length;
        int claimLength = (charactersLeft * 3 / 4) - 4;
        string longest = await MakeAsync(claimLength);
        while (longest.Length < LongestToken)
        {
            longest = await MakeAsync(++claimLength);
        }

        longest.Length.Should().Be(LongestToken);
        TokenFormCheck.TryRead(longest, out _, out _).Should().BeTrue();
        Func<Task> act = () => MakeAsync(claimLength + 1);
        (await act.Should().ThrowAsync<ArgumentException>()).Which.Message
            .Should().Contain("250000").And.NotContain("xxx", "the message holds no claim");
    }

    /// <summary>Encryption makes a token longer, so a signed token that is short enough can become too long.</summary>
    [Fact(DisplayName = "TokenCreator: makes no encrypted token of more than 250000 characters")]
    public async Task Should_RefuseTheToken_When_EncryptionMakesItTooLong()
    {
        var recipient = EncryptionKey.FromJsonWebKey(new JsonWebKey(await _decryptionKey.ExportPublicJwkAsync(Ct)));
        string encrypted = await NewCreator().CreateEncryptedAsync(NewDescription(120_000), recipient, Ct);
        TokenFormCheck.TryRead(encrypted, out _, out _).Should().BeTrue("a shorter one is the control");
        (await MakeAsync(150_000)).Length.Should().BeLessThan(LongestToken, "the signed token alone is short enough");

        Func<Task> act = () => NewCreator().CreateEncryptedAsync(NewDescription(150_000), recipient, Ct);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*250000*");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _signingKey.Dispose();
        _decryptionKey.Dispose();
    }

    private static TokenDescription NewDescription(int claimLength) => new()
    {
        Audience = TestToken.Audience,
        Claims = { ["text"] = new string('x', claimLength) },
    };

    private Task<string> MakeAsync(int claimLength) => NewCreator().CreateSignedAsync(NewDescription(claimLength), Ct);

    private TokenCreator NewCreator() => new(
        new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = _signingKey },
        new TestClock(TestClock.s_noon));
}
