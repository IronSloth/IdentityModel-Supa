using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>Times the operations that Microsoft.IdentityModel cannot do in the same way, so only the library runs.</summary>
public class RecordedBenchmarks
{
    private Operation _operation = OperationCatalog.Unset;

    /// <summary>The operations of this class.</summary>
    public static IEnumerable<string> Names => OperationCatalog.All
        .Where(info => !info.HasLimit && info.Name != OperationCatalog.ProofOperation)
        .Select(info => info.Name);

    /// <summary>The operation that runs.</summary>
    [ParamsSource(nameof(Names))]
    public string Name { get; set; } = string.Empty;

    /// <summary>Finds the operation.</summary>
    [GlobalSetup]
    public void FindOperation() => _operation = OperationCatalog.Get(Name);

    /// <summary>The library.</summary>
    [Benchmark]
    public Task Library() => _operation.RunLibrary();
}
