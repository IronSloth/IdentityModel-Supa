#Requires -Version 7.6

<#
.SYNOPSIS
Runs the release checks in build/tests/Release.Tests.ps1 that carry the given tags.

.DESCRIPTION
Runs them with Pester, and installs the pinned Pester first when it is missing.

Exits 0 when no check failed, which includes a test file without any test. Exits 1 when a check failed, when the
test file cannot be loaded, or when the file holds tests and none of them has one of the tags.

.PARAMETER Tag
The checks to run: Repo (after packing), Gate (before publishing) or Published (after publishing).

.PARAMETER Sha
The full hash of the commit that the checks are about. The test file receives it as its Sha parameter.

.PARAMETER ResultPath
Where to write the results file. Without it, none is written.

.PARAMETER ResultFormat
The format of the results file.

.EXAMPLE
./build/Invoke-ReleaseTests.ps1 -Tag Repo -Sha (git rev-parse HEAD)

.EXAMPLE
./build/Invoke-ReleaseTests.ps1 -Tag Gate -Sha (git rev-parse HEAD) -ResultPath TestResults/release/results.junit.xml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Repo', 'Gate', 'Published')]
    [string[]]$Tag,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string]$Sha,

    [ValidateNotNullOrEmpty()]
    [string]$ResultPath,

    [ValidateSet('JUnitXml', 'NUnit2.5')]
    [string]$ResultFormat = 'JUnitXml'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

. (Join-Path -Path $PSScriptRoot -ChildPath 'Import-RequiredModule.ps1')
Import-RequiredModule -ModuleName 'Pester' -RequiredVersion '6.3.0'

$testFile = Join-Path -Path $PSScriptRoot -ChildPath 'tests/Release.Tests.ps1'
# Pester passes a run whose test file does not exist, so that is checked here.
if (-not (Test-Path -LiteralPath $testFile -PathType Leaf)) {
    throw "There is no test file at '$testFile'."
}

$configuration = New-PesterConfiguration
$containerParams = @{
    Path = $testFile
    Data = @{ Sha = $Sha }
}
$configuration.Run.Container = New-PesterContainer @containerParams
$configuration.Run.PassThru = $true
$configuration.Filter.Tag = $Tag
$configuration.Output.Verbosity = 'Detailed'

if ($ResultPath) {
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputPath = $ResultPath
    $configuration.TestResult.OutputFormat = $ResultFormat
}

$result = Invoke-Pester -Configuration $configuration

if ($result.Result -ne 'Passed') {
    exit 1
}

# A run that selected nothing from a file with tests has checked nothing.
if ($result.TotalCount -gt 0 -and $result.TotalCount -eq $result.NotRunCount) {
    Write-Warning "No check has the tag $($Tag -join ' or ')."
    exit 1
}

exit 0
