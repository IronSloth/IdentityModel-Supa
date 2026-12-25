#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless each package holds exactly the assembly that the tests ran against.

.DESCRIPTION
Compares the SHA-256 of the assembly in each package with the hashes that the test job recorded from the output
folders of the test projects. The job records them after the build and before the tests, because measuring coverage
changes those files while the tests run. So a changed file cannot pass, and neither can a file that was built again
with a different result.

Every package must hold one assembly, named after the package. Every recorded assembly must be in a package, and
every test project must have had the same file.

Exits 0 when everything matches, and 1 when anything does not or a file cannot be read.

.PARAMETER PackagePath
The folder that holds the packages. Every package in it is checked.

.PARAMETER RecordPath
The CSV file with the recorded hashes, made with Get-FileHash and Export-Csv. It has the columns Hash and Path.

.EXAMPLE
./build/Test-PackedAssembly.ps1 -PackagePath artifacts/packages -RecordPath tested-assemblies.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$PackagePath,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$RecordPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Get-PackedAssembly {
    <#
    .SYNOPSIS
    Lists every assembly in a package, with its path in the package and its SHA-256.
    .PARAMETER Path
    The full path of the package file.
    .EXAMPLE
    Get-PackedAssembly -Path /work/artifacts/packages/My.Package.1.0.0.nupkg
    #>
    param([Parameter(Mandatory)][string]$Path)

    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $archive.Entries | Where-Object { $_.Name -like '*.dll' }) {
            $stream = $entry.Open()
            try {
                [pscustomobject]@{
                    Name = $entry.Name
                    Path = $entry.FullName
                    Hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
                }
            }
            finally {
                $stream.Dispose()
            }
        }
    }
    finally {
        $archive.Dispose()
    }
}

try {
    $packages = @(Get-ChildItem -Path $PackagePath -File -Filter '*.nupkg')
    if ($packages.Count -eq 0) {
        throw "There is no package in '$PackagePath'."
    }

    $records = @(Import-Csv -Path $RecordPath)
    if ($records.Count -eq 0) {
        throw "'$RecordPath' holds no recorded assembly."
    }

    $failures = [Collections.Generic.List[string]]::new()
    $packedNames = [Collections.Generic.List[string]]::new()

    foreach ($package in $packages) {
        $assemblies = @(Get-PackedAssembly -Path $package.FullName)
        $expectedName = ($package.Name -replace '\.\d+\.\d+\.\d+.*$') + '.dll'
        if ($assemblies.Count -ne 1 -or $assemblies[0].Path -cne "lib/net11.0/$expectedName") {
            $failures.Add("$($package.Name) must hold lib/net11.0/$expectedName and no other assembly.")
            continue
        }

        $packed = $assemblies[0]
        $packedNames.Add($packed.Name)
        $tested = @($records | Where-Object { (Split-Path -Path $_.Path -Leaf) -ceq $packed.Name })
        if ($tested.Count -eq 0) {
            $failures.Add("$($packed.Name) in $($package.Name) has no recorded hash, so no test ran against it.")
            continue
        }

        $different = @($tested | Where-Object { $_.Hash -ne $packed.Hash })
        foreach ($record in $different) {
            $failures.Add("$($packed.Name) in $($package.Name) is $($packed.Hash), but $($record.Path) was $($record.Hash).")
        }

        if ($different.Count -eq 0) {
            Write-Output "PASS   $($packed.Name) is the tested file: $($packed.Hash), used by $($tested.Count) test projects."
        }
    }

    $recordedNames = $records | ForEach-Object { Split-Path -Path $_.Path -Leaf } | Sort-Object -Unique
    foreach ($name in $recordedNames | Where-Object { $_ -cnotin $packedNames }) {
        $failures.Add("$name was tested, but no package holds it.")
    }
}
catch {
    # Thrown again, because a caller that does not stop on errors would go on after the original one and exit 0.
    throw "The packages could not be checked: $($_.Exception.Message)"
}

$failures | ForEach-Object { Write-Output "FAIL   $_" }
exit ($failures.Count -gt 0 ? 1 : 0)
