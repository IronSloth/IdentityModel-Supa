#Requires -Version 7.6

<#
.SYNOPSIS
Gives Select-SpeedRun, which picks the speed run that counts, and Get-SpeedCodeHash, which names the measured code.

.DESCRIPTION
Stubs: neither function does anything yet. Dot-source this file, then call the functions. The release checks and
speed.yml use the same two functions, so a report and the check always name the code in the same way.

.EXAMPLE
. ./build/Select-SpeedRun.ps1
Get-SpeedCodeHash -Commit (git rev-parse HEAD) -RepositoryPath .
#>

function Get-SpeedCodeHash {
    <#
    .SYNOPSIS
    Gives one hash for the code that a speed run measures: src/, perf/, Directory.Packages.props and global.json.
    .DESCRIPTION
    A stub that gives nothing. Two commits get the same hash exactly when these four are the same in both. No other
    file counts. The files are read from the commit and never from the working tree.
    .PARAMETER Commit
    The commit to read.
    .PARAMETER RepositoryPath
    The folder of the repository that holds the commit.
    .EXAMPLE
    Get-SpeedCodeHash -Commit HEAD -RepositoryPath .
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'A stub: nothing reads the parameters yet.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Commit,
        [Parameter(Mandatory)][string]$RepositoryPath
    )
}

function Select-SpeedRun {
    <#
    .SYNOPSIS
    Picks the first valid speed run of one system for one version of the code.
    .DESCRIPTION
    A stub that gives nothing. When it is done, it gives one object with two properties:

    - Run: the earliest valid run of that system and code, as it was passed in, or $null when there is none.
    - VoidCount: how many runs of that system and code were void before it, or in total when there is none.

    A run is void when any of its control ratios is outside 0.97 to 1.03, or when it left no report. Its result never
    makes it void, so a run that is over the limit still counts.
    .PARAMETER Run
    The runs of all systems, in any order. Each one has these properties:

    - Id: names the run and its attempt.
    - StartedAt: when it started, as a DateTime.
    - System: windows or linux.
    - CodeHash: the hash of the code it measured, from Get-SpeedCodeHash.
    - Operations: one object per measured operation, or an empty list when the run left no report. Its ControlRatio is
      a number, or $null for an operation that has no control or that the system does not support.
    .PARAMETER CodeHash
    The hash of the code to look for.
    .PARAMETER System
    The system to look for: windows or linux.
    .EXAMPLE
    Select-SpeedRun -Run $runs -CodeHash $hash -System 'windows'
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
        Justification = 'A stub: nothing reads the parameters yet.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Run,
        [Parameter(Mandatory)][AllowEmptyString()][string]$CodeHash,
        [Parameter(Mandatory)][ValidateSet('windows', 'linux')][string]$System
    )
}
