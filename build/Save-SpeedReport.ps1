#Requires -Version 7.6

<#
.SYNOPSIS
Saves the speed reports that count for a commit: speed-windows.csv and speed-linux.csv.

.DESCRIPTION
Reads every attempt of every run of speed.yml that measured the code of the commit, and lets Select-SpeedRun pick the
first valid one for each system. The check of AC-47 picks the same runs, and it also checks the numbers. This script
only fetches the files for the GitHub release, so run it after that check.

Exits 0 when both files are saved. Any failure is an error. It needs git and gh, and a clone with the whole history.

.PARAMETER Sha
The full hash of the release commit.

.PARAMETER Path
The folder that gets the two files.

.EXAMPLE
./build/Save-SpeedReport.ps1 -Sha (git rev-parse HEAD) -Path artifacts/release-files
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Sha,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Path
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

. (Join-Path -Path $PSScriptRoot -ChildPath 'Select-SpeedRun.ps1')

$repository = 'IronSloth/IdentityModel-Supa'
$root = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..')).Path
$systems = 'windows', 'linux'

function Get-GitHubList {
    <#
    .SYNOPSIS
    Reads every page of an address of GitHub's API, and gives the objects that the filter picks from each page.
    .PARAMETER Address
    The address, without the host.
    .PARAMETER Filter
    What to take from each page, as a jq filter.
    .EXAMPLE
    Get-GitHubList -Address 'repos/owner/name/actions/runs/1/artifacts' -Filter '.artifacts[]'
    #>
    param([Parameter(Mandatory)][string]$Address, [Parameter(Mandatory)][string]$Filter)

    $lines = @(& gh api --method GET --paginate $Address --jq $Filter)
    if ($LASTEXITCODE -ne 0) { throw "GitHub cannot be read at $Address." }
    $lines | ConvertFrom-Json
}

$codeHash = Get-SpeedCodeHash -Commit $Sha -RepositoryPath $root
$folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "speed-$([guid]::NewGuid().ToString('n'))"
try {
    $measured = Get-GitHubList -Address "repos/$repository/actions/workflows/speed.yml/runs?per_page=100" -Filter '.workflow_runs[]' |
        Where-Object { $_.event -ne 'pull_request' -and $_.head_repository.full_name -eq $repository } |
        Where-Object { (Get-SpeedCodeHash -Commit $_.head_sha -RepositoryPath $root) -eq $codeHash }

    $runs = @(foreach ($run in $measured) {
            $artifacts = @(Get-GitHubList -Address "repos/$repository/actions/runs/$($run.id)/artifacts?per_page=100" -Filter '.artifacts[]')
            for ($attempt = 1; $attempt -le $run.run_attempt; $attempt++) {
                $record = Get-GitHubList -Address "repos/$repository/actions/runs/$($run.id)/attempts/$attempt" -Filter '.'
                foreach ($system in $systems) {
                    $name = "speed-$system-$attempt"
                    $file = ''
                    if (@($artifacts | Where-Object { $_.name -ceq $name }).Count -gt 0) {
                        $target = Join-Path -Path $folder -ChildPath "$($run.id)-$name"
                        & gh run download $run.id --repo $repository --name $name --dir $target
                        if ($LASTEXITCODE -ne 0) { throw "The report $name of speed run $($run.id) cannot be downloaded." }
                        $file = Join-Path -Path $target -ChildPath "speed-$system.csv"
                    }
                    [pscustomobject]@{
                        Id         = "$($run.id) attempt $attempt"
                        StartedAt  = $record.run_started_at
                        System     = $system
                        CodeHash   = $codeHash
                        File       = $file
                        # An empty cell means that the operation has no control. Other text is kept, so that it counts as a bad one.
                        Operations = @(if ($file) { Import-Csv -LiteralPath $file | ForEach-Object {
                                    [pscustomobject]@{ ControlRatio = $_.controlRatio ? $_.controlRatio : $null }
                                } })
                    }
                }
            }
        })

    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    foreach ($system in $systems) {
        $choice = Select-SpeedRun -Run $runs -CodeHash $codeHash -System $system
        if (-not $choice.Run) { throw "There is no valid speed run of this code on $system." }
        Copy-Item -LiteralPath $choice.Run.File -Destination $Path
        Write-Output "PASS   speed-$system.csv comes from speed run $($choice.Run.Id)."
    }
}
finally {
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
}
