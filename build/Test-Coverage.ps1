#Requires -Version 7.6

<#
.SYNOPSIS
Fails when the tests cover less than 80.0% of the lines of either package.

.DESCRIPTION
Reads the Cobertura reports of all test projects and all systems, and merges them by source line: a line is covered
when any test on any system ran it. Each package gets its own figure.

A figure is cut to one decimal and never rounded up, so 79.96% shows as 79.9 and fails.

A package that has no code yet is reported as EMPTY, and passes. A package that no report names fails, because its
tests did not run. So does a package that has code while the reports hold no line of it.

Exits 0 when every package passes, and 1 when one fails or a report cannot be read.

.PARAMETER Path
The reports: files, or folders to search. Each one must hold at least one report, so the results of a system cannot
go missing unseen. Old reports in a folder are merged too, so empty it before a new test run.

.EXAMPLE
./build/Test-Coverage.ps1 -Path TestResults/test-windows, TestResults/test-linux

.EXAMPLE
./build/Test-Coverage.ps1 -Path build/Test-Coverage.79-9.cobertura.xml

Shows that the check can fail: this made-up report puts one package at 79.9%.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Path
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$minimumPercent = 80.0d
$packageNames = @(
    'ValhallaTech.Security.IdentityModel'
    'ValhallaTech.Security.IdentityModel.AspNetCore'
)

function Get-CoverageReport {
    <#
    .SYNOPSIS
    Lists the Cobertura reports in a file or folder, and fails when there are none.
    .PARAMETER Path
    One file or folder.
    .EXAMPLE
    Get-CoverageReport -Path TestResults/test-linux
    #>
    param([Parameter(Mandatory)][string]$Path)

    $reports = @(Get-ChildItem -Path $Path -Recurse -File -Filter '*cobertura*.xml')
    if ($reports.Count -eq 0) {
        throw "There is no coverage report in '$Path'."
    }

    $reports
}

function Get-PackageFilePath {
    <#
    .SYNOPSIS
    Gives the key of a source file within a package, which is the same on every system.
    .DESCRIPTION
    A report holds a file name relative to one of its source folders. The folders differ per system and per test
    project, and Windows may use backslashes.

    A file in the package's own folder under src gives its path inside that folder. A package may also compile files
    linked from another known package's folder; such a file gives ../<that package>/<path>. A file in neither throws.
    .PARAMETER PackageName
    The package the report names for the file, which is also the name of its folder under src.
    .PARAMETER KnownPackageName
    The names of all known packages.
    .PARAMETER SourceFolder
    The source folders the report names.
    .PARAMETER FileName
    The file name as the report holds it.
    .EXAMPLE
    Get-PackageFilePath -PackageName 'My.Package' -KnownPackageName 'My.Package' -SourceFolder 'C:\repo\src\' -FileName 'My.Package\Keys\Key.cs'

    Gives Keys/Key.cs.
    #>
    param(
        [Parameter(Mandatory)][string]$PackageName,
        [Parameter(Mandatory)][string[]]$KnownPackageName,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$SourceFolder,
        [Parameter(Mandatory)][string]$FileName
    )

    $fullNames = @(@($SourceFolder | ForEach-Object { "$_/$FileName" }) + $FileName |
            ForEach-Object { $_.Replace('\', '/') -replace '/{2,}', '/' })

    # The package's own folder comes first. A file linked from another package's folder comes after it.
    foreach ($folderName in @($PackageName) + @($KnownPackageName -cne $PackageName)) {
        $packageFolder = "/src/$folderName/"
        foreach ($fullName in $fullNames) {
            $start = $fullName.LastIndexOf($packageFolder, [StringComparison]::Ordinal)
            if ($start -ge 0) {
                $file = $fullName.Substring($start + $packageFolder.Length)
                # No path inside a package folder starts with ../, so a linked file cannot collide with an own file.
                return $folderName -ceq $PackageName ? $file : "../$folderName/$file"
            }
        }
    }

    $folders = @($KnownPackageName | ForEach-Object { "src/$_" }) -join ' and '
    throw "The report places '$FileName' of $PackageName outside $folders."
}

function Test-PackageCode {
    <#
    .SYNOPSIS
    Tells whether a package's source folder holds any C# file.
    .PARAMETER PackageName
    The package, which is also the name of its folder under src.
    .EXAMPLE
    Test-PackageCode -PackageName 'ValhallaTech.Security.IdentityModel'
    #>
    param([Parameter(Mandatory)][string]$PackageName)

    $folder = Join-Path -Path $PSScriptRoot -ChildPath "../src/$PackageName"
    $files = Get-ChildItem -Path $folder -Recurse -File -Filter '*.cs' |
        Where-Object { [IO.Path]::GetRelativePath($folder, $_.FullName) -notmatch '^(bin|obj)[\\/]' }

    @($files).Count -gt 0
}

# For each package that a report names: its source lines, and whether any test ran them.
$linesByPackage = @{}

foreach ($report in $Path | ForEach-Object { Get-CoverageReport -Path $_ }) {
    $document = [Xml.XmlDocument]::new()
    try {
        $document.Load($report.FullName)
    }
    catch {
        # Thrown again, because a caller that does not stop on errors would go on after the original one and exit 0.
        throw "'$($report.FullName)' cannot be read: $($_.Exception.Message)"
    }

    if ($null -eq $document.SelectSingleNode('/coverage/packages')) {
        throw "'$($report.FullName)' is not a Cobertura report."
    }

    $sourceFolders = @($document.SelectNodes('/coverage/sources/source') | ForEach-Object { $_.InnerText })

    foreach ($package in $document.SelectNodes('/coverage/packages/package')) {
        $name = $package.GetAttribute('name')
        if ($name -cnotin $packageNames) {
            continue
        }

        if (-not $linesByPackage.ContainsKey($name)) {
            $linesByPackage[$name] = [Collections.Generic.Dictionary[string, bool]]::new()
        }

        $lines = $linesByPackage[$name]
        foreach ($class in $package.SelectNodes('classes/class')) {
            $fileParams = @{
                PackageName      = $name
                KnownPackageName = $packageNames
                SourceFolder     = $sourceFolders
                FileName         = $class.GetAttribute('filename')
            }
            $file = Get-PackageFilePath @fileParams

            # A report lists a line under its method, under its class, or both.
            foreach ($line in $class.SelectNodes('.//line')) {
                $key = '{0}:{1}' -f $file, $line.GetAttribute('number')
                $isCovered = [long]$line.GetAttribute('hits') -gt 0
                $lines[$key] = $isCovered -or ($lines.ContainsKey($key) -and $lines[$key])
            }
        }
    }
}

$hasFailed = $false
foreach ($name in $packageNames) {
    if (-not $linesByPackage.ContainsKey($name)) {
        Write-Output "FAIL   $name is in no report, so its tests did not run."
        $hasFailed = $true
        continue
    }

    $total = $linesByPackage[$name].Count
    if ($total -eq 0) {
        if (Test-PackageCode -PackageName $name) {
            Write-Output "FAIL   $name has code, but the reports hold no line of it."
            $hasFailed = $true
        }
        else {
            Write-Output "EMPTY  $name has no code yet."
        }

        continue
    }

    $covered = @($linesByPackage[$name].Values | Where-Object { $_ }).Count
    # Cut to one decimal, not rounded, so that no figure below the minimum can reach it.
    $percent = [Math]::Floor([decimal](1000 * $covered) / $total) / 10
    $result = '{0}% ({1} of {2} lines)' -f $percent.ToString('0.0', [cultureinfo]::InvariantCulture), $covered, $total
    if ($percent -lt $minimumPercent) {
        Write-Output "FAIL   $name $result is below $minimumPercent%."
        $hasFailed = $true
    }
    else {
        Write-Output "PASS   $name $result"
    }
}

exit ($hasFailed ? 1 : 0)
