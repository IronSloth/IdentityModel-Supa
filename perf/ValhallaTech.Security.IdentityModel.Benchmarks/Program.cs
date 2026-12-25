using System;
using System.Globalization;
using System.IO;
using ValhallaTech.Security.IdentityModel.Benchmarks;

// Measures the library against Microsoft.IdentityModel and writes speed-<system>.csv. Only a run of speed.yml counts for a
// release. Exit codes: 0 the report is complete, whatever its numbers say; 1 a wrong option. Any failure is an exception,
// and then there is no report.
const string Usage =
    "Usage: --output <folder> --code-hash <hash of the measured code> [--rounds <number, 60 when missing>]";
string? output = null;
string? codeHash = null;
int rounds = 60;
for (int i = 0; i < args.Length; i += 2)
{
    string value = i + 1 < args.Length ? args[i + 1] : string.Empty;
    switch (args[i])
    {
        case "--output":
            output = value;
            break;
        case "--code-hash":
            codeHash = value;
            break;
        case "--rounds" when int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out rounds) && rounds > 0:
            break;
        default:
            Console.Error.WriteLine($"The option {args[i]} is unknown or has a wrong value. {Usage}");
            return 1;
    }
}

if (string.IsNullOrWhiteSpace(output) || string.IsNullOrWhiteSpace(codeHash))
{
    Console.Error.WriteLine($"The output folder and the code hash are required. {Usage}");
    return 1;
}

// A report of an earlier run must not pass for one of this run.
string folder = Path.GetFullPath(output);
Directory.CreateDirectory(folder);
File.Delete(Path.Combine(folder, $"speed-{SpeedReport.SystemName}.csv"));

await OperationCatalog.SetUpAsync();
Console.WriteLine($"{DateTime.Now:T} Both sides give the same result in every operation.");

var run = new SpeedRun();
run.Run(rounds, Path.Combine(folder, "benchmarkdotnet"));
string report = SpeedReport.Write(run, codeHash, folder);
Console.WriteLine(await File.ReadAllTextAsync(report));
Console.WriteLine($"The report is {report}.");
return 0;
