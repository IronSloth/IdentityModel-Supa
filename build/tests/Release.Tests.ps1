#Requires -Version 7.6

<#
.SYNOPSIS
The release and repository checks. It holds no test yet.

.DESCRIPTION
Run it with build/Invoke-ReleaseTests.ps1. Each test carries one of the tags Repo, Gate or Published.

.PARAMETER Sha
The commit that the checks are about.

.EXAMPLE
./build/Invoke-ReleaseTests.ps1 -Tag Gate -Sha (git rev-parse HEAD)
#>
[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'No test reads it until the checks are written.')]
param(
    [string]$Sha
)
