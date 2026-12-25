using System.Collections.Generic;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>AC-24: key wraps and content encryption off the house list are refused.</summary>
[Trait("AC", "AC-24")]
public class OffListEncryptionTests
{
    private static readonly string[] s_algorithms =
    [
        "RSA1_5",
        "RSA-OAEP",
        "RSA-OAEP-256",
        "dir",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A192KW",
        "A256KW",
        "A256GCMKW",
    ];

    private static readonly string[] s_encryptions = ["A128GCM", "A192GCM", "A128CBC-HS256", "A256CBC-HS512"];

    /// <summary>One case per key wrap and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> AlgorithmRows =>
        TestRows.ForBothRoutes("AC-24 T-13 refuses alg", s_algorithms);

    /// <summary>One case per content encryption and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> EncryptionRows =>
        TestRows.ForBothRoutes("AC-24 T-13 refuses enc", s_encryptions);

    /// <summary>The good token is refused when its key is wrapped in another way.</summary>
    [Theory]
    [MemberData(nameof(AlgorithmRows))]
    public Task Should_RefuseTheToken_When_ItsKeyWrapIsOffTheList(string algorithm, Route route) =>
        CheckAsync(algorithm, TestEnvelope.HouseEncryption, route);

    /// <summary>The good token is refused when its content is encrypted in another way.</summary>
    [Theory]
    [MemberData(nameof(EncryptionRows))]
    public Task Should_RefuseTheToken_When_ItsEncryptionIsOffTheList(string encryption, Route route) =>
        CheckAsync(TestEnvelope.HouseAlgorithm, encryption, route);

    private static async Task CheckAsync(string algorithm, string encryption, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            Algorithm = algorithm,
            Encryption = encryption,
        }.Seal(scenario.GoodToken());

        await checker.ShouldRefuseAsync(token, $"the good token with {algorithm} and {encryption}");
    }
}
