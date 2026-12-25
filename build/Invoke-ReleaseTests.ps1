#Requires -Version 7.6

<#
.SYNOPSIS
Runs the release checks in build/tests/Release.Tests.ps1 that carry the given tags.

.DESCRIPTION
Runs them with Pester, and installs the pinned Pester first when it is missing.

Exits 0 when at least one check ran and every selected check passed. Exits 1 when a check failed or was skipped, when
the test file cannot be loaded, or when no check has one of the tags.

.PARAMETER Tag
The checks to run: Repo (after packing), Gate (before publishing) or Published (after publishing).

.PARAMETER ExcludeTag
Leaves out the checks with this tag. Local marks the Gate checks that need the owner's login, which a workflow does not
have. The owner's PC runs those, so a warning names each check that was left out.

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

    [ValidateSet('Local')]
    [string]$ExcludeTag,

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
if ($ExcludeTag) { $configuration.Filter.ExcludeTag = $ExcludeTag }
$configuration.Output.Verbosity = 'Detailed'

if ($ResultPath) {
    $configuration.TestResult.Enabled = $true
    $configuration.TestResult.OutputPath = $ResultPath
    $configuration.TestResult.OutputFormat = $ResultFormat
}

$result = Invoke-Pester -Configuration $configuration

if ($ExcludeTag) {
    foreach ($test in $result.Tests | Where-Object { $_.Tag -contains $ExcludeTag -and @($_.Tag | Where-Object { $_ -in $Tag }).Count -gt 0 }) {
        Write-Warning "Not run here, so run it on the owner's PC: $($test.ExpandedName)"
    }
}

if ($result.Result -ne 'Passed') {
    exit 1
}

# A run that checked nothing, or that skipped a check, is no proof.
if ($result.PassedCount -eq 0) {
    Write-Warning "No check with the tag $($Tag -join ' or ') ran."
    exit 1
}
if ($result.SkippedCount + $result.InconclusiveCount -gt 0) {
    Write-Warning "$($result.SkippedCount + $result.InconclusiveCount) checks were skipped."
    exit 1
}

exit 0
