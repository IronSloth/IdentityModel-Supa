#Requires -Version 7.6

<#
.SYNOPSIS
Shows that the tests of each chain came before its code, and writes the report on it.

.DESCRIPTION
build/test-first.json lists the chains. For each one this script finds the tests commit in the history of HEAD by its
subject and its line "Chain: <letter>". It checks the commit out in a temporary worktree, runs its tests there, and
removes the worktree again. A chain with more than one tests commit is run at its last one.

Only the tests that the tests commit adds count. A method that its test class already had before is a kept test, even
when the commit changes it. Each test has to fail by its own assertion there, unless the chain names it as a guard, and
to pass at HEAD. The tests of the release checks (runner pester) are not run at HEAD, because their results there are
those of the release itself.

The report holds chains, one object for each chain, with the properties chain, testsCommit and tests. Each test has:

- name: as the test runner shows it
- kind: acceptance or unit
- class: the name of its class, without the namespace
- whenAdded: failed-assertion, failed-otherwise, not-compiled or passed, at the tests commit
- atRelease: passed, failed, skipped, missing or not-run, at HEAD

Exits 0 when every chain was done tests first. Exits 1, and names each problem, when one was not, when a chain has no
test, or when a guard of the list did not pass early. It needs git, dotnet, Node and, for chain G, gh and yq. Run
chain G before the packages are published, because its tests look at the feed.

.PARAMETER ReportPath
Where to write the report, as JSON.

.PARAMETER Chain
The chains to check. Without it, all of them. A report that lacks a chain never passes the release checks.

.EXAMPLE
./build/Test-TestFirst.ps1 -ReportPath TestResults/test-first/report.json

.EXAMPLE
./build/Test-TestFirst.ps1 -Chain C
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ReportPath = (Join-Path -Path $PSScriptRoot -ChildPath '../TestResults/test-first/report.json'),

    [ValidateNotNullOrEmpty()]
    [string[]]$Chain
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$root = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..')).Path

function Invoke-Git {
    <#
    .SYNOPSIS
    Runs git in the repository and gives its output. A command that fails stops the script.
    .PARAMETER Argument
    The arguments of git.
    .PARAMETER GoodExitCode
    The exit codes that are no failure.
    .EXAMPLE
    Invoke-Git -Argument 'rev-parse', 'HEAD'
    #>
    param([Parameter(Mandatory)][string[]]$Argument, [int[]]$GoodExitCode = 0)

    & git -C $root @Argument
    if ($LASTEXITCODE -notin $GoodExitCode) { throw "git $($Argument -join ' ') ended with exit code $LASTEXITCODE." }
}

function Invoke-InWorktree {
    <#
    .SYNOPSIS
    Checks out a commit in a temporary worktree, runs a script block with its folder, and removes the worktree.
    .PARAMETER Commit
    The commit to check out.
    .PARAMETER ScriptBlock
    What to run. It gets the folder as its argument.
    .EXAMPLE
    Invoke-InWorktree -Commit HEAD -ScriptBlock { param($Folder) Get-ChildItem -Path $Folder }
    #>
    param([Parameter(Mandatory)][string]$Commit, [Parameter(Mandatory)][scriptblock]$ScriptBlock)

    # A short name, because some paths below it are long.
    $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "tf-$([guid]::NewGuid().ToString('n').Substring(0, 8))"
    Invoke-Git -Argument 'worktree', 'add', '--quiet', '--detach', $folder, $Commit | Out-Null
    try {
        & $ScriptBlock $folder
    }
    finally {
        # PowerShell first, because git cannot delete paths as long as those of the npm packages on every PC.
        Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction Continue
        Invoke-Git -Argument 'worktree', 'remove', '--force', $folder | Out-Null
    }
}

function Get-TestsCommit {
    <#
    .SYNOPSIS
    Gives the tests commits of a chain, the oldest first.
    .PARAMETER Plan
    The chain, from build/test-first.json.
    .EXAMPLE
    Get-TestsCommit -Plan $plan
    #>
    param([Parameter(Mandatory)][object]$Plan)

    $line = "^$([regex]::Escape($Plan.testsCommit.line))$"
    $commits = Invoke-Git -Argument 'log', '--topo-order', '--reverse', '--no-merges', '--extended-regexp', "--grep=$line", '--format=%H %s', 'HEAD'
    $commits | Where-Object { ($_ -split ' ', 2)[1].StartsWith("$($Plan.testsCommit.subjectPrefix) ", [StringComparison]::Ordinal) } |
        ForEach-Object { ($_ -split ' ', 2)[0] }
}

function Invoke-DotnetTest {
    <#
    .SYNOPSIS
    Builds the solution in a folder, runs its tests, and gives one object for each test.
    .PARAMETER Folder
    The worktree.
    .PARAMETER Class
    The test classes to run, without their namespaces. Without it, all of them.
    .EXAMPLE
    Invoke-DotnetTest -Folder /tmp/tf-1234 -Class 'JwkReaderTests'
    #>
    param([Parameter(Mandatory)][string]$Folder, [string[]]$Class)

    Push-Location -LiteralPath $Folder
    try {
        $build = @(& dotnet build -c Release 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) {
            $errors = @($build -match '\berror\b' | Select-Object -Unique -First 3)
            Write-Warning "The build failed: $($errors -join ' / ')"
            return $Class | ForEach-Object {
                [pscustomobject]@{ Project = ''; Class = $_; Method = ''; Name = "every test of $_"; Outcome = 'not-compiled' }
            }
        }

        $arguments = @('test', '-c', 'Release', '--no-build', '--results-directory', 'TestResults/first', '--results-directory-layout', 'per-module',
            '--report-xunit-xml', '--report-xunit-xml-filename', 'results.xml')
        if ($Class) { $arguments += @('--filter-class') + ($Class | ForEach-Object { "*.$_" }) }
        # Its exit code says little: tests have to fail here, and a project without any of the classes also counts as
        # failed. What counts is in the results files.
        $run = @(& dotnet @arguments 2>&1 | ForEach-Object { "$_" })
        $files = @(Get-Item -Path 'TestResults/first/*/*/results.xml')
        if ($files.Count -eq 0) {
            throw "The tests left no results: $(@($run | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' / ')"
        }

        foreach ($file in $files) {
            $document = [Xml.XmlDocument]::new()
            $document.Load($file.FullName)
            foreach ($test in $document.SelectNodes('//test')) {
                $failure = $test.SelectSingleNode('failure')
                $type = $failure ? $failure.GetAttribute('exception-type') : ''
                [pscustomobject]@{
                    Project = $file.Directory.Parent.Name
                    Class   = ($test.GetAttribute('type') -split '[.+]')[-1]
                    Method  = $test.GetAttribute('method')
                    Name    = $test.GetAttribute('name')
                    Outcome = switch ($test.GetAttribute('result')) {
                        'Pass' { 'passed' }
                        # xUnit's own exceptions are assertions, apart from the ones about a test that could not run.
                        'Fail' { $type -cmatch '^(Xunit\.Sdk\.(?!Test)\w+|Moq\.MockException)$' ? 'failed-assertion' : 'failed-otherwise' }
                        default { 'skipped' }
                    }
                }
            }
        }
    }
    finally {
        Pop-Location
    }
}

function Get-DotnetChainTest {
    <#
    .SYNOPSIS
    Gives the tests that the tests commit of a .NET chain adds, with their results at that commit.
    .PARAMETER Commit
    The tests commits of the chain, the oldest first.
    .EXAMPLE
    Get-DotnetChainTest -Commit 1273c5c
    #>
    param([Parameter(Mandatory)][string[]]$Commit)

    $before = "$($Commit[0])^"
    $changed = @(Invoke-Git -Argument 'diff', '--name-status', '--no-renames', $before, $Commit[-1], '--', 'test/*.cs' | Where-Object { $_ -notmatch '^D' })
    $classPattern = '(?m)^\s*(?:public|internal)[\w ]*\bclass\s+(\w+)'
    $classes = @()
    $kept = @{}
    foreach ($entry in $changed) {
        $status, $path = $entry -split "`t"
        $text = @(Invoke-Git -Argument 'show', "$($Commit[-1]):$path") -join "`n"
        $names = @([regex]::Matches($text, $classPattern) | ForEach-Object { $_.Groups[1].Value })
        if ($text -match '\[(Fact|Theory)\b') { $classes += $names }
        if ($status -eq 'A') { continue }

        # The text from before tells which test methods the class already had.
        $project = ($path -split '/')[1]
        $textBefore = @(Invoke-Git -Argument 'show', "${before}:$path") -join "`n"
        foreach ($name in $names) { $kept["$project/$name"] = $textBefore }
    }
    if ($classes.Count -eq 0) { return }

    $results = Invoke-InWorktree -Commit $Commit[-1] -ScriptBlock {
        param([string]$Folder)
        Invoke-DotnetTest -Folder $Folder -Class ($classes | Sort-Object -Unique)
    }
    foreach ($test in $results) {
        $textBefore = $kept["$($test.Project)/$($test.Class)"]
        if (-not $textBefore -or $textBefore -cnotmatch "\b$([regex]::Escape($test.Method))\(") { $test }
    }
}

function Get-PesterChainTest {
    <#
    .SYNOPSIS
    Gives the release checks that the tests commits of a chain add, with their results at the last of them.
    .PARAMETER Commit
    The tests commits of the chain, the oldest first.
    .PARAMETER Criterion
    The criteria of the chain. The other checks in the file belong to no chain.
    .EXAMPLE
    Get-PesterChainTest -Commit e3b64e0, f817df8 -Criterion 'AC-47'
    #>
    param([Parameter(Mandatory)][string[]]$Commit, [Parameter(Mandatory)][string[]]$Criterion)

    . (Join-Path -Path $PSScriptRoot -ChildPath 'Import-RequiredModule.ps1')
    Import-RequiredModule -ModuleName 'Pester' -RequiredVersion '6.3.0'

    $path = 'build/tests/Release.Tests.ps1'
    $textBefore = @(Invoke-Git -Argument 'show', "$($Commit[0])^:$path" -GoodExitCode 0, 128 2>$null) -join "`n"
    $sha = $Commit[-1]
    $names = @($Criterion | ForEach-Object { "*$_[: ]*" })

    # A check that reads a file of the default branch has to see the branch as it was then, and not as it is today.
    $program = Get-Command -Name 'gh' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($program) {
        $pinned = {
            $arguments = @($args | ForEach-Object { $_ -match '^repos/[^/]+/[^/]+/contents/[^?]+$' ? "$_`?ref=$sha" : $_ })
            & $program @arguments
        }.GetNewClosure()
        Set-Item -Path 'Function:global:gh' -Value $pinned
    }
    try {
        $result = Invoke-InWorktree -Commit $sha -ScriptBlock {
            param([string]$Folder)

            $configuration = New-PesterConfiguration
            $configuration.Run.Container = New-PesterContainer -Path (Join-Path -Path $Folder -ChildPath $path) -Data @{ Sha = $sha }
            $configuration.Run.PassThru = $true
            $configuration.Filter.FullName = $names
            $configuration.Output.Verbosity = 'None'
            Invoke-Pester -Configuration $configuration
        }
    }
    finally {
        if ($program) { Remove-Item -Path 'Function:global:gh' }
    }

    foreach ($test in $result.Tests | Where-Object { $_.Result -ne 'NotRun' -and -not $textBefore.Contains("It '$($_.Name)'") }) {
        $isAssertion = @($test.ErrorRecord).Count -gt 0 -and
            @($test.ErrorRecord | Where-Object { $_.FullyQualifiedErrorId -cne 'PesterAssertionFailed' }).Count -eq 0
        [pscustomobject]@{
            Project = ''
            Class   = ''
            Method  = $test.Name
            Name    = $test.ExpandedName
            Outcome = switch ($test.Result) {
                'Passed' { 'passed' }
                'Failed' { $isAssertion ? 'failed-assertion' : 'failed-otherwise' }
                default { 'skipped' }
            }
        }
    }
}

function Get-ChainProblem {
    <#
    .SYNOPSIS
    Says what keeps a chain from having been done tests first.
    .PARAMETER Plan
    The chain, from build/test-first.json.
    .PARAMETER Test
    Its tests, as the report holds them.
    .EXAMPLE
    Get-ChainProblem -Plan $plan -Test $tests
    #>
    param([Parameter(Mandatory)][object]$Plan, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Test)

    if ($Test.Count -eq 0) { return 'has no test, so nothing shows that the tests came first.' }

    foreach ($id in $Plan.acceptance) {
        $pattern = "(?<![\w-])$([regex]::Escape($id))(?!\d)"
        if (@($Test | Where-Object { $_.kind -eq 'acceptance' -and $_.name -cmatch $pattern }).Count -eq 0) { "has no test for $id." }
    }
    foreach ($class in @($Plan.unitTestClasses) + @($Plan.otherUnitTestClasses)) {
        if (@($Test | Where-Object { $_.kind -eq 'unit' -and $_.class -ceq $class }).Count -eq 0) { "has no test in $class." }
    }
    foreach ($guard in $Plan.guards) {
        if (@($Test | Where-Object { $_.whenAdded -eq 'passed' -and $_.name -ceq $guard.name }).Count -eq 0) {
            "names the guard '$($guard.name)', and no such test passed when it was added."
        }
    }

    $guardNames = @($Plan.guards | ForEach-Object { $_.name })
    foreach ($item in $Test) {
        if ($item.whenAdded -ne 'failed-assertion' -and -not ($item.whenAdded -eq 'passed' -and $item.name -cin $guardNames)) {
            "has the test '$($item.name)', which was '$($item.whenAdded)' when it was added."
        }
        if ($item.atRelease -notin 'passed', 'not-run') { "has the test '$($item.name)', which is '$($item.atRelease)' at HEAD." }
    }
}

# No build process may outlive its build, or it would hold files in a temporary worktree.
$toolSettings = @{ MSBUILDDISABLENODEREUSE = '1'; UseSharedCompilation = 'false'; DOTNET_CLI_UI_LANGUAGE = 'en'; NO_COLOR = '1' }
$previousSettings = @{}
foreach ($name in $toolSettings.Keys) {
    $previousSettings[$name] = [Environment]::GetEnvironmentVariable($name)
    [Environment]::SetEnvironmentVariable($name, $toolSettings[$name])
}
$previousEncoding = [Console]::OutputEncoding
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

try {
    $planned = @((Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'test-first.json') -Raw | ConvertFrom-Json).chains |
            Where-Object { -not $Chain -or $_.chain -in $Chain })
    if ($planned.Count -eq 0) { throw 'build/test-first.json lists no such chain, so there is nothing to show.' }

    $atHead = @{}
    if ($planned.runner -contains 'dotnet') {
        Write-Output 'Running the whole suite at HEAD.'
        $atHeadResults = Invoke-InWorktree -Commit 'HEAD' -ScriptBlock { param([string]$Folder) Invoke-DotnetTest -Folder $Folder }
        foreach ($test in $atHeadResults) {
            $key = "$($test.Project)/$($test.Class)/$($test.Name)"
            # Two tests with one name are only both good when both passed.
            if (-not $atHead.Contains($key) -or $atHead[$key] -eq 'passed') { $atHead[$key] = $test.Outcome }
        }
    }

    $problems = [Collections.Generic.List[string]]::new()
    $report = foreach ($plan in $planned) {
        $commits = @(Get-TestsCommit -Plan $plan)
        if ($commits.Count -eq 0) {
            $problems.Add("Chain $($plan.chain) has no tests commit in the history of HEAD.")
            continue
        }

        $isDotnet = $plan.runner -eq 'dotnet'
        $added = @($isDotnet ? (Get-DotnetChainTest -Commit $commits) : (Get-PesterChainTest -Commit $commits -Criterion $plan.acceptance))
        $outside = @($plan.outsideTheChain | ForEach-Object { $_.class })
        $left = @($added | Where-Object { $_.Class -cin $outside })
        $unitClasses = @($plan.unitTestClasses) + @($plan.otherUnitTestClasses)
        $tests = @($added | Where-Object { $_.Class -cnotin $outside } | Sort-Object -Property Project, Class, Name | ForEach-Object {
                $outcome = $isDotnet ? ($atHead["$($_.Project)/$($_.Class)/$($_.Name)"] ?? 'missing') : 'not-run'
                [ordered]@{
                    name      = $_.Name
                    kind      = $_.Class -and $_.Class -cin $unitClasses ? 'unit' : 'acceptance'
                    class     = $_.Class
                    whenAdded = $_.Outcome
                    atRelease = $outcome -like 'failed-*' ? 'failed' : $outcome
                }
            })

        $chainProblems = @(Get-ChainProblem -Plan $plan -Test $tests)
        $chainProblems | ForEach-Object { $problems.Add("Chain $($plan.chain) $_") }
        $counts = @($tests | Group-Object -Property { $_.whenAdded } | Sort-Object -Property Name | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
        $verdict = $chainProblems.Count -eq 0 ? 'PASS' : 'FAIL'
        Write-Information "$verdict   Chain $($plan.chain) at $($commits[-1]): $counts. At HEAD: $(
            @($tests | Group-Object -Property { $_.atRelease } | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', ')." -InformationAction Continue
        if ($left.Count -gt 0) {
            Write-Information "       Left out, as the list says: $($left.Count) tests of $(($left.Class | Sort-Object -Unique) -join ', ')." -InformationAction Continue
        }

        [ordered]@{ chain = $plan.chain; testsCommit = $commits[-1]; tests = $tests }
    }

    $folder = Split-Path -Path $ReportPath -Parent
    if ($folder) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    @{ chains = @($report) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ReportPath -Encoding utf8
}
finally {
    [Console]::OutputEncoding = $previousEncoding
    foreach ($name in $toolSettings.Keys) { [Environment]::SetEnvironmentVariable($name, $previousSettings[$name]) }
}

$problems | ForEach-Object { Write-Output "FAIL   $_" }
exit ($problems.Count -gt 0 ? 1 : 0)
