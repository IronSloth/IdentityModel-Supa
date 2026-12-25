using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using AwesomeAssertions.Execution;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-1: every house signing algorithm works.</summary>
[Trait("AC", "AC-1")]
public class SigningAlgorithmTests
{
    private static readonly Dictionary<string, (string Algorithm, int SignatureLength)> s_rows = new()
    {
        ["makes and accepts ES384 without naming it"] = ("ES384", 96),
        ["makes and accepts ES512"] = ("ES512", 132),
        ["makes and accepts ML-DSA-65"] = ("ML-DSA-65", 3309),
        ["makes and accepts ML-DSA-87"] = ("ML-DSA-87", 4627),
    };

    /// <summary>One case per key and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-1", s_rows.Keys);

    /// <summary>A token that the library makes names its algorithm and key, and its public key checks it.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_AcceptTheToken_When_TheLibraryMadeIt(string row, Route route)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        (string algorithm, int signatureLength) = s_rows[row];
        await using var scenario = new TokenScenario();
        using SigningKey key = algorithm is "ES384" ? SigningKey.Generate() : SigningKey.Generate(algorithm);
        var creator = new TokenCreator(
            new TokenCreatorOptions
            {
                Issuer = TokenScenario.Issuer,
                SigningKey = key,
                AllowES512 = algorithm is "ES512",
                AllowMLDsa = algorithm is "ML-DSA-65" or "ML-DSA-87",
            },
            scenario.Clock);

        string token = await creator.CreateSignedAsync(
            new TokenDescription { Audience = TokenScenario.Audience, Subject = TokenScenario.Subject },
            cancellationToken);

        string publicJwk = await key.ExportPublicJwkAsync(cancellationToken);
        JsonElement header = TestToken.ReadHeader(token);
        using (new AssertionScope())
        {
            TestToken.ReadText(header, "alg").Should().Be(algorithm);
            TestToken.ReadText(header, "typ").Should().Be("at+jwt");
            TestToken.ReadText(header, "kid").Should().NotBeNullOrEmpty()
                .And.Be(TestToken.ReadText(JsonElement.Parse(publicJwk), "kid"));
            TestToken.ReadPart(token, 2).Should().HaveCount(signatureLength);
        }

        scenario.Issuers.Publish(TokenScenario.Issuer, JsonNode.Parse(publicJwk)!); // The text is not "null".
        TokenChecker checker = await scenario.StartAsync(route, options =>
        {
            options.AllowES512 = algorithm is "ES512";
            options.AllowMLDsa = algorithm is "ML-DSA-65" or "ML-DSA-87";
        });
        await checker.ShouldAcceptAsync(token, "the token that the library made");
    }
}
