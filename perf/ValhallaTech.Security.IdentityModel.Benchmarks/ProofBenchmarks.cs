using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// Times the check of a DPoP proof. A proof counts once, so the proofs are made before each iteration, outside the time. That
/// needs a number of runs that is known, and not one that BenchmarkDotNet finds by itself.
/// </summary>
[InvocationCount(ProofsPerIteration)]
public class ProofBenchmarks
{
    private const int ProofsPerIteration = 64;

    private Operation _operation = OperationCatalog.Unset;

    /// <summary>The one operation of this class.</summary>
    [Params(OperationCatalog.ProofOperation)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Finds the operation.</summary>
    [GlobalSetup]
    public void FindOperation() => _operation = OperationCatalog.Get(Name);

    /// <summary>Makes a new proof for each run of the next iteration.</summary>
    [IterationSetup]
    public void MakeProofs() => _operation.Prepare!(ProofsPerIteration); // This operation always has one.

    /// <summary>The library.</summary>
    [Benchmark]
    public Task Library() => _operation.RunLibrary();
}
