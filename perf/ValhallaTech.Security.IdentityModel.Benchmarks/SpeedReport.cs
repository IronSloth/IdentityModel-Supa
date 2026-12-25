using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using BenchmarkDotNet.Running;
using Microsoft.IdentityModel.JsonWebTokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Writes <c>speed-&lt;system&gt;.csv</c>, with one line for each operation. The release checks read it by the names of its
/// columns. A value that was not measured is empty.
/// </summary>
internal static class SpeedReport
{
    private const string Header =
        "operation,supported,libraryMeanNs,microsoftMeanNs,controlMeanNs,ratio,controlRatio,"
        + "libraryVersion,microsoftVersion,runtimeVersion,benchmarkDotNetVersion,codeHash,note";

    /// <summary>The name of this system in the report.</summary>
    /// <exception cref="PlatformNotSupportedException">No report exists for this system.</exception>
    internal static string SystemName =>
        OperatingSystem.IsWindows() ? "windows"
        : OperatingSystem.IsLinux() ? "linux"
        : throw new PlatformNotSupportedException("The speed is measured on Windows and on Linux only.");

    /// <summary>Writes the report.</summary>
    /// <param name="run">The finished run.</param>
    /// <param name="codeHash">The hash of the measured code.</param>
    /// <param name="folder">The folder that gets the file.</param>
    /// <returns>The path of the file.</returns>
    internal static string Write(SpeedRun run, string codeHash, string folder)
    {
        string path = Path.Combine(folder, $"speed-{SystemName}.csv");
        File.WriteAllLines(path, OperationCatalog.All.Select(info => WriteLine(run, info, codeHash)).Prepend(Header));

        return path;
    }

    private static string WriteLine(SpeedRun run, OperationInfo info, string codeHash)
    {
        double? library = run.MeanOf(info.Name, nameof(LimitedBenchmarks.Library));
        double? microsoft = run.MeanOf(info.Name, nameof(LimitedBenchmarks.Microsoft));
        double? control = run.MeanOf(info.Name, nameof(LimitedBenchmarks.Control));
        IEnumerable<string> cells =
        [
            info.Name,
            info.IsSupported ? "yes" : "no",
            Write(library, "0.0"),
            Write(microsoft, "0.0"),
            Write(control, "0.0"),
            Write(library / microsoft, "0.0000"),
            Write(control / microsoft, "0.0000"),
            VersionOf(typeof(TokenValidator)),
            VersionOf(typeof(JsonWebTokenHandler)),
            Environment.Version.ToString(),
            VersionOf(typeof(BenchmarkRunner)),
            codeHash,
            info.Note,
        ];

        return string.Join(',', cells.Select(Quote));
    }

    private static string Write(double? number, string format) =>
        number?.ToString(format, CultureInfo.InvariantCulture) ?? string.Empty;

    /// <summary>
    /// Reads the version of a package from its assembly. All three packages give the first three numbers to both.
    /// </summary>
    private static string VersionOf(Type type) => type.Assembly.GetName().Version!.ToString(3); // Every assembly has one.

    private static string Quote(string cell) => $"\"{cell.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
}
