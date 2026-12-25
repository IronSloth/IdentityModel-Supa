using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Records which system and .NET runtime this test run used, and which signatures they support.</summary>
public class PlatformReportTests
{
    private static readonly JsonSerializerOptions s_jsonOptions = new() { WriteIndented = true };

    /// <summary>Each run leaves <c>platform.json</c> in its results directory, with what this system measured.</summary>
    [Fact]
    public async Task Should_WritePlatformJson_When_IntegrationTestsRun()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string path = Path.Combine(TestResultsDirectory.Path, "platform.json");
        bool supportsMLDsa65 = CanSignAndVerify(MLDsaAlgorithm.MLDsa65);
        bool supportsMLDsa87 = CanSignAndVerify(MLDsaAlgorithm.MLDsa87);
        var report = new
        {
            system = RuntimeInformation.OSDescription,
            runtimeVersion = Environment.Version.ToString(),
            supportsMLDsa65,
            supportsMLDsa87,
        };

        Directory.CreateDirectory(TestResultsDirectory.Path);
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(report, s_jsonOptions), cancellationToken);

        using var written = JsonDocument.Parse(await File.ReadAllTextAsync(path, cancellationToken));
        JsonElement root = written.RootElement;
        root.GetProperty("system").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("runtimeVersion").GetString().Should().Be(Environment.Version.ToString());
        root.GetProperty("supportsMLDsa65").GetBoolean().Should().Be(supportsMLDsa65);
        root.GetProperty("supportsMLDsa87").GetBoolean().Should().Be(supportsMLDsa87);
    }

    /// <summary>
    /// Makes and checks one signature, because <see cref="MLDsa.IsSupported"/> speaks for ML-DSA as a whole and not
    /// for one size. Any failure other than a missing platform feature fails the test.
    /// </summary>
    private static bool CanSignAndVerify(MLDsaAlgorithm algorithm)
    {
        if (!MLDsa.IsSupported)
        {
            return false;
        }

        try
        {
            byte[] data = [1, 2, 3];
            using var key = MLDsa.GenerateKey(algorithm);
            key.VerifyData(data, key.SignData(data)).Should().BeTrue("a wrong answer of {0} is a fault", algorithm.Name);

            return true;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }
}
