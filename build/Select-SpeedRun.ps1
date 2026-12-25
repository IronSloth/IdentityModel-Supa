#Requires -Version 7.6

<#
.SYNOPSIS
Gives Select-SpeedRun, which picks the speed run that counts, and Get-SpeedCodeHash, which names the measured code.

.DESCRIPTION
Dot-source this file, then call the functions. The release checks, speed.yml and Save-SpeedReport.ps1 use the same
functions, so they always name the code, and pick a run, in the same way.

.EXAMPLE
. ./build/Select-SpeedRun.ps1
Get-SpeedCodeHash -Commit (git rev-parse HEAD) -RepositoryPath .
#>

function Get-SpeedCodeHash {
    <#
    .SYNOPSIS
    Gives one hash for the code that a speed run measures: src/, perf/, Directory.Packages.props and global.json.
    .DESCRIPTION
    Two commits get the same hash exactly when these four are the same in both. No other file counts. The files are
    read from the commit and never from the working tree. A commit that holds none of the four gives nothing.
    .PARAMETER Commit
    The commit to read.
    .PARAMETER RepositoryPath
    The folder of the repository that holds the commit.
    .EXAMPLE
    Get-SpeedCodeHash -Commit HEAD -RepositoryPath .
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$RepositoryPath
    )

    # One line for each of the four, with git's own hash of its content. The hash of a folder covers every file in it.
    $entries = @(& git -C $RepositoryPath ls-tree --full-tree $Commit -- src perf Directory.Packages.props global.json)
    if ($LASTEXITCODE -ne 0) { throw "git cannot read the commit '$Commit' in '$RepositoryPath'." }
    if ($entries.Count -eq 0) { return }

    $bytes = [Text.Encoding]::UTF8.GetBytes($entries -join "`n")
    [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes))
}

function Test-SpeedControl {
    <#
    .SYNOPSIS
    Says whether the control of one operation leaves its run valid.
    .DESCRIPTION
    An operation without a control does. A control that is there has to be a number from 0.97 to 1.03.
    .PARAMETER Operation
    The operation, as Select-SpeedRun takes it.
    .EXAMPLE
    Test-SpeedControl -Operation ([pscustomobject]@{ ControlRatio = 1.01 })
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][object]$Operation
    )

    # A caller that read the numbers itself names the columns that held something else.
    if ($Operation.PSObject.Properties['Unreadable'] -and $Operation.Unreadable -contains 'controlRatio') { return $false }
    if ($null -eq $Operation.ControlRatio) { return $true }

    $ratio = 0.0
    $text = [Convert]::ToString($Operation.ControlRatio, [cultureinfo]::InvariantCulture)
    $isNumber = [double]::TryParse($text, 'Float', [cultureinfo]::InvariantCulture, [ref]$ratio)
    $isNumber -and $ratio -ge 0.97 -and $ratio -le 1.03
}

function Select-SpeedRun {
    <#
    .SYNOPSIS
    Picks the first valid speed run of one system for one version of the code.
    .DESCRIPTION
    Gives one object with two properties:

    - Run: the earliest valid run of that system and code, as it was passed in, or $null when there is none.
    - VoidCount: how many runs of that system and code were void before it, or in total when there is none.

    A run is void when any of its control ratios is not a number from 0.97 to 1.03, or when it left no report. Its
    result never makes it void, so a run that is over the limit still counts.
    .PARAMETER Run
    The runs of all systems, in any order. Each one has these properties:

    - Id: names the run and its attempt.
    - StartedAt: when it started, as a DateTime.
    - System: windows or linux.
    - CodeHash: the hash of the code it measured, from Get-SpeedCodeHash.
    - Operations: one object per measured operation, or an empty list when the run left no report. Its ControlRatio is
      a number, or $null for an operation that has no control or that the system does not support. It may also have
      Unreadable, with the names of the columns that held something else than a number.
    .PARAMETER CodeHash
    The hash of the code to look for.
    .PARAMETER System
    The system to look for: windows or linux.
    .EXAMPLE
    Select-SpeedRun -Run $runs -CodeHash $hash -System 'windows'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Run,
        [Parameter(Mandatory)][AllowEmptyString()][string]$CodeHash,
        [Parameter(Mandatory)][ValidateSet('windows', 'linux')][string]$System
    )

    $voidCount = 0
    $candidates = $Run | Where-Object { $_.System -eq $System -and $_.CodeHash -eq $CodeHash } | Sort-Object -Property StartedAt
    foreach ($candidate in $candidates) {
        $operations = @($candidate.Operations)
        $broken = @($operations | Where-Object { -not (Test-SpeedControl -Operation $_) })
        if ($operations.Count -gt 0 -and $broken.Count -eq 0) {
            return [pscustomobject]@{ Run = $candidate; VoidCount = $voidCount }
        }

        $voidCount++
    }

    [pscustomobject]@{ Run = $null; VoidCount = $voidCount }
}
