using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>Times the operations with a limit: the library, Microsoft.IdentityModel, and the control.</summary>
public class LimitedBenchmarks
{
    private Operation _operation = OperationCatalog.Unset;

    /// <summary>The operations of this class.</summary>
    public static IEnumerable<string> Names => OperationCatalog.All
        .Where(info => info.HasLimit && info.IsSupported)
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

    /// <summary>Microsoft.IdentityModel alone.</summary>
    [Benchmark]
    public Task Microsoft() => _operation.RunMicrosoft!(); // Every operation with a limit has one.

    /// <summary>
    /// The control: the same as <see cref="Microsoft"/> once more. A difference between the two is noise of the machine.
    /// </summary>
    [Benchmark]
    public Task Control() => _operation.RunMicrosoft!();
}
