#Requires -Version 7.6

<#
.SYNOPSIS
Tests the scripts in build/ that decide about a release.

.DESCRIPTION
Runs in CI on every pull request. It needs git, and neither GitHub nor a build of the library. Release.Tests.ps1 holds
the checks of the release itself, and it already covers which speed run counts.

.EXAMPLE
Invoke-Pester -Path build/tests/Scripts.Tests.ps1
#>

BeforeAll {
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    $build = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..')).Path
    . (Join-Path -Path $build -ChildPath 'Select-SpeedRun.ps1')

    function Add-Commit {
        # Writes files into a repository, commits them, and gives the hash of the commit.
        param([string]$Folder, [hashtable]$File, [string[]]$Message)

        if (-not (Test-Path -LiteralPath $Folder)) { & git init --quiet $Folder }
        foreach ($path in $File.Keys) {
            $target = Join-Path -Path $Folder -ChildPath $path
            New-Item -ItemType Directory -Path (Split-Path -Path $target) -Force | Out-Null
            Set-Content -LiteralPath $target -Value $File[$path]
        }
        $messages = $Message | ForEach-Object { '--message', $_ }
        & git -C $Folder -c core.safecrlf=false add --all
        & git -C $Folder -c user.name=Test -c user.email=test@example.test -c commit.gpgsign=false commit --quiet @messages
        & git -C $Folder rev-parse HEAD
    }
}

Describe 'Select-SpeedRun' {
    It 'treats a control of <Name> as <Expected>' -ForEach @(
        @{ Name = 'other text'; Operation = @{ ControlRatio = 'NaN%' }; Expected = 'void' }
        @{ Name = 'NaN'; Operation = @{ ControlRatio = [double]::NaN }; Expected = 'void' }
        @{ Name = 'a cell that the caller could not read'; Operation = @{ ControlRatio = $null; Unreadable = @('controlRatio') }; Expected = 'void' }
        @{ Name = 'a number as text'; Operation = @{ ControlRatio = '1.0021' }; Expected = 'valid' }
        @{ Name = 'nothing, with another cell that could not be read'; Operation = @{ ControlRatio = $null; Unreadable = @('libraryMeanNs') }; Expected = 'valid' }
    ) {
        $run = [pscustomobject]@{
            Id = 1; StartedAt = [datetime]'2027-01-01'; System = 'linux'; CodeHash = 'code'
            Operations = @([pscustomobject]@{ ControlRatio = 1.0 }, [pscustomobject]$Operation)
        }

        $choice = Select-SpeedRun -Run $run -CodeHash 'code' -System 'linux'

        ($choice.Run ? 'valid' : 'void') | Should-BeString $Expected
        $choice.VoidCount | Should-Be ($choice.Run ? 0 : 1)
    }
}

Describe 'Get-SpeedCodeHash' {
    It 'gives nothing for a commit without measured code, and stops when there is no such commit' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'no-code'
        $commit = Add-Commit -Folder $folder -File @{ 'docs/a.md' = 'text' } -Message 'docs'

        Get-SpeedCodeHash -Commit $commit -RepositoryPath $folder | Should-BeNull
        { Get-SpeedCodeHash -Commit ('0' * 40) -RepositoryPath $folder 2>$null } | Should-Throw
    }

    It 'reads the commit and not the working tree' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'dirty'
        $commit = Add-Commit -Folder $folder -File @{ 'src/a.cs' = 'committed' } -Message 'code'
        $before = Get-SpeedCodeHash -Commit $commit -RepositoryPath $folder

        Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'src/a.cs') -Value 'changed'

        $before | Should-MatchString '^[0-9a-f]{64}$'
        Get-SpeedCodeHash -Commit $commit -RepositoryPath $folder | Should-BeString $before
    }
}

Describe 'The files of a release' {
    # A stand-in for gh answers from $answers, by the end of the address. An address without an answer does not exist.
    BeforeAll {
        $sha = 'a' * 40
        $names = 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore'
        $previousGh = Get-Item -Path 'Function:global:gh' -ErrorAction Ignore

        Set-Item -Path 'Function:global:gh' -Value {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'run') {
                $folder = New-Item -ItemType Directory -Path $args[[Array]::IndexOf($args, '--dir') + 1] -Force
                & $global:releaseTest.Download $folder.FullName $args[[Array]::IndexOf($args, '--name') + 1]
                return
            }
            $address = @($args -like 'repos/*') + @($args -like 'users/*') | Select-Object -First 1
            $key = $global:releaseTest.Answers.Keys | Where-Object { $address -like "*$_*" } | Select-Object -First 1
            if ($key) { return $global:releaseTest.Answers[$key] }
            $global:LASTEXITCODE = 1
            'gh: Not Found (HTTP 404)'
        }
    }

    AfterAll {
        Remove-Item -Path 'Function:global:gh'
        if ($previousGh) { Set-Item -Path 'Function:global:gh' -Value $previousGh.ScriptBlock }
        Remove-Variable -Name 'releaseTest' -Scope Global -ErrorAction Ignore
    }

    It 'the packages are <Name>' -ForEach @(
        @{ Name = 'ready'; Change = {}; Problem = '' }
        @{ Name = 'refused when their CI run failed'; Problem = "has the conclusion 'failure'"
            Change = { $answers['ci.yml/runs'] = '{"workflow_runs":[{"id":7,"run_started_at":"2027-01-01","conclusion":"failure"}]}' }
        }
        @{ Name = 'refused when no push of the commit ran in CI'; Problem = 'No push of'; Change = { $answers['ci.yml/runs'] = '{"workflow_runs":[]}' } }
        @{ Name = 'refused when the tag exists'; Problem = 'already has the tag 1.0.0'; Change = { $answers['git/ref/tags/1.0.0'] = '{"ref":"refs/tags/1.0.0"}' } }
        @{ Name = 'refused when the feed has one of them'; Problem = 'already has ValhallaTech.Security.IdentityModel.AspNetCore 1.0.0'
            Change = { $answers['AspNetCore/versions'] = '[{"name":"1.0.0"}]' }
        }
        @{ Name = 'refused when a later core package would do'; Problem = 'and not exactly [1.0.0]'; Change = { $need = '1.0.0' } }
        @{ Name = 'refused when they come from another commit'; Problem = 'and not aaaa'; Change = { $commit = 'b' * 40 } }
    ) {
        $answers = @{ 'ci.yml/runs' = '{"workflow_runs":[{"id":7,"run_started_at":"2027-01-01","conclusion":"success"}]}' }
        $need = '[1.0.0]'
        $commit = $sha
        . $Change
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $made = New-Item -ItemType Directory -Path "$target-made"
        foreach ($id in $names) {
            $archive = [IO.Compression.ZipFile]::Open((Join-Path -Path $made -ChildPath "$id.1.0.0.nupkg"), 'Create')
            $writer = [IO.StreamWriter]::new($archive.CreateEntry("$id.nuspec").Open())
            $writer.Write("<package><metadata><id>$id</id><version>1.0.0</version><repository commit=`"$commit`" /><dependencies>")
            if ($id -like '*AspNetCore') { $writer.Write("<dependency id=`"$($names[0])`" version=`"$need`" />") }
            $writer.Write('</dependencies></metadata></package>')
            $writer.Dispose()
            $archive.Dispose()
        }
        $download = { param([string]$Folder) Copy-Item -Path "$made/*" -Destination $Folder }.GetNewClosure()
        $global:releaseTest = @{ Answers = $answers; Download = $download }

        $global:LASTEXITCODE = 0
        try {
            $output = @(& (Join-Path -Path $build -ChildPath 'Save-ReleasePackage.ps1') -Sha $sha -Version 1.0.0 -Path $target) -join "`n"
            $exitCode = $LASTEXITCODE
        }
        catch { $output = $_.Exception.Message; $exitCode = 1 }

        $exitCode | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem) | Should-Be $true -Because $output
    }

    It 'the speed reports are those of the first valid run' {
        $commit = & git -C $build rev-parse HEAD
        $answers = @{
            'speed.yml/runs'  = @{ id = 9; event = 'workflow_dispatch'; run_attempt = 2; head_sha = $commit
                head_repository = @{ full_name = 'IronSloth/IdentityModel-Supa' }
            } | ConvertTo-Json -Compress
            '9/attempts/1'    = '{"run_started_at":"2027-01-01T10:00:00Z"}'
            '9/attempts/2'    = '{"run_started_at":"2027-01-01T11:00:00Z"}'
            # The first attempt left no report for Linux.
            '9/artifacts'     = '{"name":"speed-windows-1"}', '{"name":"speed-windows-2"}', '{"name":"speed-linux-2"}'
        }
        $download = {
            param([string]$Folder, [string]$Name)
            $system = ($Name -split '-')[1]
            Set-Content -LiteralPath (Join-Path -Path $Folder -ChildPath "speed-$system.csv") -Value 'operation,controlRatio', "$Name,1.00", 'no control,'
        }
        $global:releaseTest = @{ Answers = $answers; Download = $download }
        $target = Join-Path -Path $TestDrive -ChildPath 'reports'

        & (Join-Path -Path $build -ChildPath 'Save-SpeedReport.ps1') -Sha $commit -Path $target | Out-Null

        $first = Get-ChildItem -LiteralPath $target | Sort-Object -Property Name | ForEach-Object { (Import-Csv -LiteralPath $_.FullName)[0].operation }
        ($first -join ' ') | Should-BeString 'speed-linux-2 speed-windows-1'
    }
}

Describe 'Test-TestFirst' {
    # A small repository with one chain. A stand-in for dotnet writes the results that the commit holds in results.txt,
    # one test on each line: the class, the method, the name, and the type of its exception when it failed.
    BeforeAll {
        $standIn = @'
param([string]$Script, [string]$Report)
function global:dotnet {
    $lines = @(Get-Content -LiteralPath 'results.txt')
    if ($args[0] -eq 'build') {
        $global:LASTEXITCODE = $lines -contains 'does not compile' ? 1 : 0
        return
    }
    $folder = New-Item -ItemType Directory -Path 'TestResults/first/Some.Tests/net11.0_x64' -Force
    $tests = foreach ($line in $lines | Where-Object { $_ }) {
        $class, $method, $name, $type = $line -split '\|'
        $result = $type ? 'Fail' : 'Pass'
        $failure = $type ? "<failure exception-type=`"$type`" />" : ''
        "<test type=`"Some.Tests.$class`" method=`"$method`" name=`"$name`" result=`"$result`">$failure</test>"
    }
    Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'results.xml') -Value "<a>$tests</a>"
    $global:LASTEXITCODE = 0
}
& $Script -ReportPath $Report
exit $LASTEXITCODE
'@
        $chain = @{
            chain = 'A'; runner = 'dotnet'; testsCommit = @{ subjectPrefix = 'test(WI-1):'; line = 'Chain: A' }
            acceptance = @('AC-1'); unitTestClasses = @('PartTests'); otherUnitTestClasses = @()
            guards = @(@{ criterion = 'AC-1'; name = 'AC-1: is off'; reason = 'Made up' })
            outsideTheChain = @(@{ class = 'HelperTests'; reason = 'Made up' })
        }
        $kept = 'public class OldTests { [Fact] public void Kept() { } '
        $assertion = 'Xunit.Sdk.XunitException'
        $goodRed = @("NewTests|Works|AC-1: works|$assertion", 'NewTests|IsOff|AC-1: is off|', "PartTests|Reads|reads|$assertion",
            'HelperTests|Helps|helps|', 'OldTests|Kept|kept|')
    }

    It 'reports <Name>' -ForEach @(
        @{ Name = 'a chain that was done tests first'; Change = {}; ExitCode = 0; Problem = '' }
        @{ Name = 'a test that passed when it was added'; ExitCode = 1; Problem = "'AC-1: works', which was 'passed' when it was added"
            Change = { $red[0] = 'NewTests|Works|AC-1: works|' }
        }
        @{ Name = 'a test that failed for another reason'; ExitCode = 1; Problem = "'reads', which was 'failed-otherwise' when it was added"
            Change = { $red[2] = 'PartTests|Reads|reads|System.NullReferenceException' }
        }
        @{ Name = 'tests that did not compile'; ExitCode = 1; Problem = "which was 'not-compiled' when it was added"
            Change = { $red = @('does not compile') }
        }
        @{ Name = 'a guard that no longer exists'; ExitCode = 1; Problem = "names the guard 'AC-1: is off'"
            Change = { $red[1] = "NewTests|IsOff|AC-1: is off|$assertion" }
        }
        @{ Name = 'a test that fails at HEAD'; ExitCode = 1; Problem = "'reads', which is 'failed' at HEAD"
            Change = { $green[2] = "PartTests|Reads|reads|$assertion" }
        }
        @{ Name = 'a test that is gone at HEAD'; ExitCode = 1; Problem = "'AC-1: works', which is 'missing' at HEAD"
            Change = { $green = $green[1..4] }
        }
        @{ Name = 'a tests commit without a new test'; ExitCode = 1; Problem = 'has no test, so nothing shows that the tests came first'
            Change = { $red = @('OldTests|Kept|kept|') }
        }
    ) {
        $red = @($goodRed)
        $green = @($goodRed -replace '\|[\w.]+Exception$', '|')
        . $Change
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $files = @{
            'build/Test-TestFirst.ps1' = Get-Content -LiteralPath (Join-Path -Path $build -ChildPath 'Test-TestFirst.ps1') -Raw
            'build/test-first.json'    = @{ chains = @($chain) } | ConvertTo-Json -Depth 5
            'test/Some.Tests/Old.cs'   = "$kept }"
            'results.txt'              = ''
        }
        Add-Commit -Folder $folder -File $files -Message 'chore: start' | Out-Null
        $testFiles = @{
            'test/Some.Tests/New.cs' = "public class NewTests { [Fact] }`npublic class PartTests { }`npublic class HelperTests { }"
            # A commit may change a test that was already there. That one does not count.
            'test/Some.Tests/Old.cs' = "$kept /* changed */ }"
            'results.txt'            = $red
        }
        $testsCommit = Add-Commit -Folder $folder -File $testFiles -Message 'test(WI-1): add the tests', 'Chain: A'
        Add-Commit -Folder $folder -File @{ 'results.txt' = $green; 'src/a.cs' = 'code' } -Message 'feat: add the code' | Out-Null
        $runner = Join-Path -Path $TestDrive -ChildPath 'Run.ps1'
        Set-Content -LiteralPath $runner -Value $standIn
        $reportPath = Join-Path -Path $folder -ChildPath 'report.json'

        $script = Join-Path -Path $folder -ChildPath 'build/Test-TestFirst.ps1'
        $output = @(& pwsh -NoProfile -NonInteractive -File $runner -Script $script -Report $reportPath 2>&1) -join "`n"

        $LASTEXITCODE | Should-Be $ExitCode -Because $output
        $output.Contains($Problem) | Should-Be $true -Because $output
        $report = (Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json).chains[0]
        $report.testsCommit | Should-BeString $testsCommit
        @($report.tests | Where-Object { $_.name -in 'kept', 'helps' }).Count | Should-Be 0
        @(& git -C $folder worktree list).Count | Should-Be 1 -Because 'the temporary worktrees have to be removed'
    }
}
