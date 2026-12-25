using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Order;
using BenchmarkDotNet.Running;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Runs the three benchmarks of an operation right after each other, in another order each round. So a machine that gets
/// slower or faster during the run changes all three alike. Each of the 6 orders comes once in 6 rounds.
/// </summary>
/// <param name="round">The number of the round.</param>
internal sealed class RoundOrderer(int round) : DefaultOrderer
{
    private const string Library = nameof(LimitedBenchmarks.Library);
    private const string Microsoft = nameof(LimitedBenchmarks.Microsoft);
    private const string Control = nameof(LimitedBenchmarks.Control);

    private static readonly string[][] s_orders =
    [
        [Library, Microsoft, Control],
        [Control, Microsoft, Library],
        [Microsoft, Control, Library],
        [Library, Control, Microsoft],
        [Control, Library, Microsoft],
        [Microsoft, Library, Control],
    ];

    /// <inheritdoc/>
    public override IEnumerable<BenchmarkCase> GetExecutionOrder(
        ImmutableArray<BenchmarkCase> benchmarksCase,
        IEnumerable<BenchmarkLogicalGroupRule>? order = null)
    {
        string[] sides = s_orders[round % s_orders.Length];

        return benchmarksCase
            .GroupBy(benchmark => benchmark.Parameters[nameof(LimitedBenchmarks.Name)])
            .SelectMany(operation => operation.OrderBy(
                benchmark => Array.IndexOf(sides, benchmark.Descriptor.WorkloadMethod.Name)));
    }
}
