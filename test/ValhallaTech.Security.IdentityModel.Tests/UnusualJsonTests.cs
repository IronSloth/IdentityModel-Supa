using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests JSON that is no text or cannot be written. It gives a refusal or a clear error.</summary>
public class UnusualJsonTests
{
    /// <summary>Half of a surrogate pair is no text, so the header is not JSON that can be read.</summary>
    [Fact(DisplayName = "TokenFormCheck: refuses a header name with half of a surrogate pair")]
    public void Should_RefuseToken_When_HeaderNameIsNoText()
    {
        string token = $$"""{{TestToken.Encode("""{"alg":"ES384","\uD800":1}""")}}.e30.c2ln""";

        TokenFormCheck.TryRead(token, out _, out string? error).Should().BeFalse();

        error.Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>A key ID that is no text belongs to no key, and the other key of the set still counts.</summary>
    [Fact(DisplayName = "JwkReader: leaves out a published key whose ID is half of a surrogate pair")]
    public void Should_LeaveOutKey_When_KeyIdIsNoText()
    {
        string good = TestKeys.NewPublic("k1").ToJsonString();
        string keySet = $$"""{"keys":[{"kty":"EC","kid":"\uD800"},{{good}}]}""";

        bool isKeySet = JwkReader.TryReadPublished(
            keySet,
            new HashSet<string> { SigningAlgorithms.ES384 },
            out IReadOnlyDictionary<string, IssuerKey> keys);

        isKeySet.Should().BeTrue();
        keys.Keys.Should().Equal("k1");
    }

    /// <summary>A claim's value that JSON cannot hold is an error that names the claim.</summary>
    [Fact(DisplayName = "TokenCreator: names a claim that cannot be written as JSON")]
    public async Task Should_NameClaim_When_ValueCannotBeWritten()
    {
        using var key = SigningKey.Generate();
        var creator = new TokenCreator(new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = key });
        var description = new TokenDescription { Audience = TestToken.Audience };
        description.Claims["score"] = double.NaN;

        Func<Task> act = () => creator.CreateSignedAsync(description, TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*score*");
    }
}
