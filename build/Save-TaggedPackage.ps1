#Requires -Version 7.6

<#
.SYNOPSIS
Downloads the packages that CI built for a version that already has its tag.

.DESCRIPTION
Reads from GitHub which commit the tag of the version is at, and takes the artifact nuget-packages of the CI run that the
push of this commit to master started, as the job pack uploaded it. The whole run must have succeeded, and the artifact
must hold exactly the packages of the version.

It publishes nothing and only reads from GitHub, so it can run at any time. nuget-org.yml runs it before it publishes a
version on nuget.org.

Exits 0 when the packages are there. Anything else is an error. It needs gh, with a login that can read the repository
and its workflow runs.

.PARAMETER Version
The version, which is also the name of the tag.

.PARAMETER Path
The folder that gets the packages. It must not hold any yet.

.EXAMPLE
./build/Save-TaggedPackage.ps1 -Version 1.0.0 -Path artifacts/nuget-org
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')]
    [string]$Version,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Path
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$repository = 'IronSloth/IdentityModel-Supa'
$ids = 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore'

. (Join-Path -Path $PSScriptRoot -ChildPath 'Save-JobArtifact.ps1')

if (Test-Path -Path (Join-Path -Path $Path -ChildPath '*.nupkg')) { throw "'$Path' already holds packages." }

# This address gives the commit, also when the tag is an object of its own.
$answer = & gh api --method GET "repos/$repository/commits/tags/$Version"
if ($LASTEXITCODE -ne 0) { throw "GitHub gives no commit for the tag $Version." }
$sha = ($answer | ConvertFrom-Json).sha
if ($sha -cnotmatch '\A[0-9a-f]{40}\z') { throw "GitHub gives '$sha' as the commit of the tag $Version." }

$answer = & gh api --method GET "repos/$repository/actions/workflows/ci.yml/runs?head_sha=$sha&event=push&branch=master&per_page=100"
if ($LASTEXITCODE -ne 0) { throw "The CI runs of $sha cannot be read." }
$run = ($answer | ConvertFrom-Json).workflow_runs | Sort-Object -Property run_started_at -Descending | Select-Object -First 1
if (-not $run) { throw "No push of $sha to master started a CI run." }
if ($run.conclusion -cne 'success') { throw "CI run $($run.id) of $sha has the conclusion '$($run.conclusion)'." }

$upload = @{ Name = 'nuget-packages'; JobName = 'pack'; StepName = 'Upload the packages' }
Save-JobArtifact -Repository $repository -RunId $run.id @upload -Path $Path

$expected = @($ids | ForEach-Object { "$_.$Version.nupkg" } | Sort-Object) -join ', '
$found = @(Get-ChildItem -LiteralPath $Path -File -Recurse | ForEach-Object { $_.Name } | Sort-Object) -join ', '
if ($found -cne $expected) { throw "The packages of CI run $($run.id) are '$found', and not '$expected'." }

Write-Output "PASS   CI run $($run.id) built $expected for the tag $Version, at commit $sha."
exit 0
