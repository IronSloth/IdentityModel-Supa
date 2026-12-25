using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.EncryptedTokens;

/// <summary>
/// AC-22: compressed and password-wrapped tokens are refused without the work. The limits only show that the work was not
/// done. No other test runs at the same time, because the memory of the whole process is measured.
/// </summary>
[Trait("AC", "AC-22")]
[Collection(typeof(MeasuredAlone))]
public class RefusedWithoutWorkTests
{
    private const int ExpandedLength = 100 * 1024 * 1024;
    private const long MostBytes = 10 * 1024 * 1024;
    private const int Rounds = 2_000_000_000;

    /// <summary>The longest token that the library reads. A longer one would be refused for its length.</summary>
    private const int LongestToken = 250_000;

    private static readonly TimeSpan s_longestCheck = TimeSpan.FromSeconds(1);

    /// <summary>The length of the wrapping key of each password-based key wrap.</summary>
    private static readonly Dictionary<string, int> s_passwordRows = new()
    {
        ["PBES2-HS256+A128KW"] = 16,
        ["PBES2-HS384+A192KW"] = 24,
        ["PBES2-HS512+A256KW"] = 32,
    };

    /// <summary>One case per password-based key wrap and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> PasswordRows =>
        TestRows.ForBothRoutes("AC-22 T-11 refuses 2000000000 rounds of", s_passwordRows.Keys);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> CompressedRows =>
        TestRows.ForBothRoutes("AC-22 T-10", ["refuses the compressed good token"]);

    /// <summary>One case per route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> ExpandingRows =>
        TestRows.ForBothRoutes("AC-22 T-10", ["refuses content that expands to 100 MB"]);

    /// <summary>A token with <c>zip</c> is refused, also when it holds the good token.</summary>
    [Theory]
    [MemberData(nameof(CompressedRows))]
    public async Task Should_RefuseTheToken_When_ItIsCompressed(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = MakeCompressedToken(scenario, Compress(Encoding.UTF8.GetBytes(scenario.GoodToken()), repeat: 1));

        await checker.ShouldRefuseAsync(token, row);
    }

    /// <summary>The content is not expanded, so the check needs little memory.</summary>
    [Theory]
    [MemberData(nameof(ExpandingRows))]
    public async Task Should_NeedLittleMemory_When_TheContentWouldExpand(string row, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        byte[] block = new byte[1024 * 1024];
        string token = MakeCompressedToken(scenario, Compress(block, ExpandedLength / block.Length));
        token.Length.Should().BeLessThan(LongestToken, "the token is not refused for its length");

        long before = GC.GetTotalAllocatedBytes(precise: true);
        await checker.ShouldRefuseAsync(token, row);
        long allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        allocated.Should().BeLessThan(MostBytes);
    }

    /// <summary>The key is not derived from a password, so the check ends at once.</summary>
    [Theory]
    [MemberData(nameof(PasswordRows))]
    public async Task Should_EndAtOnce_When_TheKeyIsWrappedWithAPassword(string algorithm, Route route)
    {
        await using var scenario = new EncryptedScenario();
        EncryptedTokenChecker checker = await scenario.StartAsync(route);
        string token = MakePasswordToken(algorithm);

        long start = Stopwatch.GetTimestamp();
        await checker.ShouldRefuseAsync(token, algorithm);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        elapsed.Should().BeLessThan(s_longestCheck);
    }

    private static string MakeCompressedToken(EncryptedScenario scenario, byte[] compressed) =>
        new TestEnvelope(scenario.ApiKey, EncryptedScenario.KeyId)
        {
            ChangeHeader = header => header["zip"] = "DEF",
        }.Seal(compressed);

    private static byte[] Compress(byte[] block, int repeat)
    {
        using var result = new MemoryStream();
        using (var deflate = new DeflateStream(result, CompressionLevel.SmallestSize))
        {
            for (int count = 0; count < repeat; count++)
            {
                deflate.Write(block);
            }
        }

        return result.ToArray();
    }

    /// <summary>
    /// Writes a token whose key wrap asks for all those rounds. Its other parts are random, because making it right would
    /// take the rounds too.
    /// </summary>
    private static string MakePasswordToken(string algorithm)
    {
        var header = new JsonObject
        {
            ["alg"] = algorithm,
            ["enc"] = TestEnvelope.HouseEncryption,
            ["kid"] = EncryptedScenario.KeyId,
            ["cty"] = "JWT",
            ["p2s"] = TestEnvelope.Encode(RandomNumberGenerator.GetBytes(16)),
            ["p2c"] = Rounds,
        };

        return string.Join(
            '.',
            TestEnvelope.Encode(Encoding.UTF8.GetBytes(header.ToJsonString())),
            TestEnvelope.Encode(RandomNumberGenerator.GetBytes(32 + 8)),
            TestEnvelope.Encode(RandomNumberGenerator.GetBytes(12)),
            TestEnvelope.Encode(RandomNumberGenerator.GetBytes(300)),
            TestEnvelope.Encode(RandomNumberGenerator.GetBytes(16)));
    }
}

/// <summary>Tests in this collection run when no other test runs.</summary>
[CollectionDefinition(DisableParallelization = true)]
public class MeasuredAlone;
