#Requires -Version 7.6

<#
.SYNOPSIS
Downloads the packages that CI built and tested for a commit, and checks everything that could stop their release.

.DESCRIPTION
Takes the artifact nuget-packages of the CI run that the push of the commit to master started. A run of a pull request
never counts, because it tests a merge and not the commit itself. The whole run must have succeeded.

Then it checks the packages with Test-ReleasePackage.ps1, and that neither the feed nor the repository has this version
yet. It publishes nothing and only reads from GitHub, so it can run at any time. release.yml runs it before anybody is
asked for approval, and again right before the first package is pushed.

Exits 0 when the packages are ready, and 1 when they are not or something cannot be read. It needs gh.

.PARAMETER Sha
The full hash of the release commit.

.PARAMETER Version
The version to release.

.PARAMETER Path
The folder that gets the packages. It must not hold any yet.

.EXAMPLE
./build/Save-ReleasePackage.ps1 -Sha (git rev-parse HEAD) -Version 1.0.0 -Path artifacts/release
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Sha,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Path
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$owner = 'IronSloth'
$repository = "$owner/IdentityModel-Supa"

function Get-GitHubItem {
    <#
    .SYNOPSIS
    Reads one address of GitHub's API. An address that GitHub does not know gives nothing, and any other failure stops.
    .PARAMETER Address
    The address, without the host.
    .EXAMPLE
    Get-GitHubItem -Address 'repos/owner/name'
    #>
    param([Parameter(Mandatory)][string]$Address)

    $output = @(& gh api --method GET $Address 2>&1 | ForEach-Object { "$_" }) -join "`n"
    if ($LASTEXITCODE -eq 0) { return $output | ConvertFrom-Json }
    if ($output -notmatch '\(HTTP 404\)') { throw "GitHub cannot be read at ${Address}: $output" }
}

$runs = (Get-GitHubItem -Address "repos/$repository/actions/workflows/ci.yml/runs?head_sha=$Sha&event=push&branch=master&per_page=100").workflow_runs
$run = $runs | Sort-Object -Property run_started_at -Descending | Select-Object -First 1
if (-not $run) { throw "No push of $Sha to master started a CI run." }
if ($run.conclusion -cne 'success') { throw "CI run $($run.id) of $Sha has the conclusion '$($run.conclusion)'." }

if (Get-GitHubItem -Address "repos/$repository/git/ref/tags/$Version") { throw "The repository already has the tag $Version." }

if (Test-Path -Path (Join-Path -Path $Path -ChildPath '*.nupkg')) { throw "'$Path' already holds packages." }
& gh run download $run.id --repo $repository --name nuget-packages --dir $Path
if ($LASTEXITCODE -ne 0) { throw "The packages of CI run $($run.id) cannot be downloaded." }

& (Join-Path -Path $PSScriptRoot -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $Path -Sha $Sha -Version $Version
if ($LASTEXITCODE -ne 0) { exit 1 }

foreach ($package in Get-ChildItem -LiteralPath $Path -File -Filter '*.nupkg') {
    # The feed never replaces a version, so a half-finished release has to be cleaned up by the owner first.
    $id = $package.Name.Substring(0, $package.Name.Length - ".$Version.nupkg".Length)
    $published = Get-GitHubItem -Address "users/$owner/packages/nuget/$id/versions?per_page=100"
    if (@($published | Where-Object { $_.name -eq $Version }).Count -gt 0) { throw "The feed already has $id $Version." }
}

Write-Output "PASS   The packages of CI run $($run.id) are ready, and the feed does not have $Version yet."
exit 0
