#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless the feed has exactly the packages in a folder.

.DESCRIPTION
Runs right after the packages were published. nuget-org.yml also runs it before it publishes on nuget.org, to check
that GitHub Packages still has the packages of the release. It downloads each package from the feed and compares it with
the one in the folder, as Compare-PublishedPackage.ps1 says. What the feed has now is all that counts, and not how each
push ended.

A package can take a while to show up on the feed, so this waits for it.

Exits 0 when the feed has the same packages, and 1 when it has another one, when one does not show up in time, or when
the feed cannot be read. It needs gh, with a login that can read packages.

.PARAMETER PackagePath
The folder that holds the packages that CI built.

.PARAMETER Version
The version of the packages.

.PARAMETER WaitMinutes
How long to wait for packages that the feed does not show yet.

.EXAMPLE
./build/Test-PublishedPackage.ps1 -PackagePath artifacts/release -Version 1.0.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$PackagePath,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [ValidateRange(0, 10)]
    [int]$WaitMinutes = 5
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

. (Join-Path -Path $PSScriptRoot -ChildPath 'Compare-PublishedPackage.ps1')

$packages = @(Get-ChildItem -LiteralPath $PackagePath -File -Filter '*.nupkg')
if ($packages.Count -eq 0) { throw "'$PackagePath' holds no packages." }

$deadline = [datetime]::UtcNow.AddMinutes($WaitMinutes)
$results = [ordered]@{}
$missing = $packages
while ($true) {
    foreach ($package in $missing) {
        $results[$package.Name] = Compare-PublishedPackage -Package $package -Version $Version
    }
    $missing = @($packages | Where-Object { -not $results[$_.Name].IsThere })
    if ($missing.Count -eq 0 -or [datetime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Seconds 15
}

foreach ($result in $results.Values) {
    if ($result.IsSame) { Write-Output "PASS   The feed has the same $($result.Id) $Version ($($result.Match))." }
    elseif ($result.IsThere) {
        Write-Output ("FAIL   The feed has another $($result.Id) $Version than the one that CI built. The release stops here, " +
            'and the owner has to look at the feed.')
    }
    else {
        Write-Output ("FAIL   The feed does not show $($result.Id) $Version after $WaitMinutes minutes. " +
            'Run the failed jobs of this run again.')
    }
}
exit (@($results.Values | Where-Object { -not $_.IsSame }).Count -gt 0 ? 1 : 0)
