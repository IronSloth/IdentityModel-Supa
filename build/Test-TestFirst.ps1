#Requires -Version 7.6

<#
.SYNOPSIS
Writes the report on whether the tests of each chain came before its code. The report is still empty.

.DESCRIPTION
A stub. It runs no test and reports no chain, so an empty report must never count as proof that a chain was done
tests first. The chains, their tests and their guards are listed in build/test-first.json, which it does not read
yet.

Exits 0 when the report is written.

.PARAMETER ReportPath
Where to write the report, as JSON.

.EXAMPLE
./build/Test-TestFirst.ps1 -ReportPath TestResults/test-first/report.json
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ReportPath = (Join-Path -Path $PSScriptRoot -ChildPath '../TestResults/test-first/report.json')
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$folder = Split-Path -Path $ReportPath -Parent
if ($folder) {
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
}

@{ chains = @() } | ConvertTo-Json | Set-Content -Path $ReportPath -Encoding utf8
