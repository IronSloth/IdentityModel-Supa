using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Testing.Platform.Builder;
using Microsoft.Testing.Platform.Configurations;
using Microsoft.Testing.Platform.Extensions.TestHost;
using Microsoft.Testing.Platform.Services;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>
/// Keeps the results directory of this test run, as the test platform decided it. The project file registers this
/// class with the platform, which calls <see cref="AddExtensions"/> before any test runs.
/// </summary>
public sealed class TestResultsDirectory : ITestHostApplicationLifetime
{
    private static string? s_path;

    private TestResultsDirectory(string path) => s_path = path;

    /// <summary>The full path of the directory that holds the results of this run.</summary>
    public static string Path =>
        s_path ?? throw new InvalidOperationException("The test platform did not register the results directory.");

    /// <inheritdoc />
    public string Uid => "ValhallaTech.TestResultsDirectory";

    /// <inheritdoc />
    public string Version => "1.0.0";

    /// <inheritdoc />
    public string DisplayName => "Test results directory";

    /// <inheritdoc />
    public string Description => "Tells the tests where this run keeps its results.";

    /// <summary>Registers this class with the test platform.</summary>
    /// <param name="builder">The builder of the test application.</param>
    /// <param name="arguments">The command-line arguments, which are not used.</param>
    public static void AddExtensions(ITestApplicationBuilder builder, string[] arguments)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.TestHost.AddTestHostApplicationLifetime(
            services => new TestResultsDirectory(services.GetConfiguration().GetTestResultDirectory()));
    }

    /// <inheritdoc />
    public Task<bool> IsEnabledAsync() => Task.FromResult(true);

    /// <inheritdoc />
    public Task BeforeRunAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public Task AfterRunAsync(int exitCode, CancellationToken cancellationToken) => Task.CompletedTask;
}
