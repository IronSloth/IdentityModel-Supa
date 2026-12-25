using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Loggers;
using BenchmarkDotNet.Mathematics;
using BenchmarkDotNet.Reports;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.Emit;
using BenchmarkDotNet.Validators;
using Perfolizer.Horology;
using Perfolizer.Mathematics.OutlierDetection;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Runs every benchmark in many short rounds, all in this process, so that both sides use the same key objects. The time of a
/// benchmark comes from the measurements of all rounds together.
/// </summary>
internal sealed class SpeedRun
{
    private static readonly Type[] s_benchmarks =
        [typeof(LimitedBenchmarks), typeof(RecordedBenchmarks), typeof(ProofBenchmarks)];

    /// <summary>The nanoseconds per run that each iteration measured, for each operation and benchmark.</summary>
    private readonly Dictionary<(string Operation, string Benchmark), List<double>> _times = [];

    /// <summary>Runs the benchmarks.</summary>
    /// <param name="rounds">How many rounds count. One more runs first and does not, because .NET compiles the code in it.</param>
    /// <param name="logFolder">The folder that gets the logs of BenchmarkDotNet.</param>
    /// <exception cref="InvalidOperationException">A benchmark did not run.</exception>
    internal void Run(int rounds, string logFolder)
    {
        for (int round = 0; round <= rounds; round++)
        {
            Summary[] summaries = BenchmarkRunner.Run(s_benchmarks, NewConfig(round, logFolder));
            foreach (Summary summary in summaries)
            {
                ThrowIfIncomplete(summary);
                if (round > 0)
                {
                    Keep(summary);
                }
            }

            Console.WriteLine($"{DateTime.Now:T} Round {round} of {rounds} is done.");
        }
    }

    /// <summary>
    /// Gives the mean time of a benchmark in nanoseconds, without the slow outliers, as BenchmarkDotNet leaves them out by
    /// default. Null when the benchmark does not exist.
    /// </summary>
    /// <param name="operation">The operation.</param>
    /// <param name="benchmark">The name of the benchmark's method.</param>
    internal double? MeanOf(string operation, string benchmark)
    {
        if (!_times.TryGetValue((operation, benchmark), out List<double>? times))
        {
            return null;
        }

        var all = new Statistics(times);

        return times.Where(time => !all.IsUpperOutlier(time)).Average();
    }

    private static ManualConfig NewConfig(int round, string logFolder) => ManualConfig.CreateEmpty()
        .AddJob(Job.Default
            .WithToolchain(InProcessEmitToolchain.Instance)
            .WithIterationTime(TimeInterval.FromMilliseconds(50)) // Short, so the three sides run close to each other.
            .WithWarmupCount(1)
            .WithIterationCount(5)
            .WithUnrollFactor(1) // The slowest run takes milliseconds, so a loop costs nothing next to it.
            .WithEvaluateOverhead(false)
            .WithOutlierMode(OutlierMode.DontRemove) // They are left out of all rounds together, in MeanOf.
            .DontEnforcePowerPlan())
        .WithOrderer(new RoundOrderer(round))
        .AddValidator(JitOptimizationsValidator.FailOnError)
        .AddLogger(NullLogger.Instance) // The log files get everything.
        .WithArtifactsPath(Path.Combine(logFolder, $"round-{round:00}"));

    private static void ThrowIfIncomplete(Summary summary)
    {
        if (summary.HasCriticalValidationErrors)
        {
            string errors = string.Join(' ', summary.ValidationErrors.Select(error => error.Message));
            throw new InvalidOperationException($"BenchmarkDotNet does not run the benchmarks. {errors}");
        }

        if (summary.Reports.IsEmpty || summary.Reports.Any(report => !report.Success))
        {
            throw new InvalidOperationException($"A benchmark did not run. The log is {summary.LogFilePath}.");
        }
    }

    private void Keep(Summary summary)
    {
        foreach (BenchmarkReport report in summary.Reports)
        {
            (string, string) key = ((string)report.BenchmarkCase.Parameters[nameof(LimitedBenchmarks.Name)],
                report.BenchmarkCase.Descriptor.WorkloadMethod.Name);
            if (!_times.TryGetValue(key, out List<double>? times))
            {
                _times.Add(key, times = []);
            }

            times.AddRange(report.GetResultRuns().Select(run => run.GetAverageTime().Nanoseconds));
        }
    }
}
