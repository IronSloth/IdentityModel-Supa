#Requires -Version 7.6

<#
.SYNOPSIS
The release and repository checks, one test for each criterion or for each of its parts.

.DESCRIPTION
Run it with build/Invoke-ReleaseTests.ps1. Each test carries the tag of the moment it runs at:

- Repo: in CI after packing. It reads the packages in artifacts/packages, and CI's results in TestResults/test-windows
  and TestResults/test-linux.
- Gate: before publishing. A Gate test that also has the tag Local needs the owner's login or a full clone, so it runs
  on the owner's PC.
- Published: after publishing.

A test collects every problem it finds and fails with the whole list. A record that is not there yet is a problem and
never a pass. Everything is read from the commit under test, not from the working tree. The two exceptions are the
packages and results above, and the scripts of build/, which must be the ones of that commit.

It needs git, gh, yq, dotnet and npm. Every call to GitHub only reads.

.PARAMETER Sha
The full hash of the commit that the checks are about.

.PARAMETER PackageSource
Where the AC-54 project gets the ValhallaTech packages. The default is the feed. Before publishing, give a folder that
holds the built packages instead.

.EXAMPLE
./build/Invoke-ReleaseTests.ps1 -Tag Gate -Sha (git rev-parse HEAD)

.EXAMPLE
$data = @{ Sha = git rev-parse HEAD; PackageSource = 'artifacts/packages' }
$container = New-PesterContainer -Path build/tests/Release.Tests.ps1 -Data $data
Invoke-Pester -Container $container -TagFilter Published -FullNameFilter '*AC-54*'

Runs the AC-54 project against packages that are not published yet.
#>
[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'The tests read both, in script blocks that the analyzer does not follow.')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string]$Sha,

    [ValidateNotNullOrEmpty()]
    [string]$PackageSource = 'https://nuget.pkg.github.com/IronSloth/index.json'
)

BeforeAll {
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    $root = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '../..')).Path
    . (Join-Path -Path $root -ChildPath 'build/Select-SpeedRun.ps1')

    $repository = 'IronSloth/IdentityModel-Supa'
    $repositoryUrl = "https://github.com/$repository"
    $owner = 'IronSloth'
    $feed = 'https://nuget.pkg.github.com/IronSloth/index.json'
    $releaseVersion = '1.0.0'
    $packageIds = @('ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore')
    $systems = @('windows', 'linux')
    $approvalContext = 'release/security-review'
    $publishEnvironment = 'nuget-private'

    # Outside the repository, so that nothing in it reaches the projects that are built there.
    $tempRoot = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "release-checks-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    $cache = @{}

    $previousEncoding = [Console]::OutputEncoding
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    # No build process may outlive its build, or it would hold files in the temporary folder.
    $toolSettings = @{
        MSBUILDDISABLENODEREUSE = '1'
        UseSharedCompilation    = 'false'
        DOTNET_CLI_UI_LANGUAGE  = 'en'
        NO_COLOR                = '1'
    }
    $previousSettings = @{}
    foreach ($name in $toolSettings.Keys) {
        $previousSettings[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $toolSettings[$name])
    }

    # ---- Tools, git and GitHub ----

    function Invoke-Tool {
        # Runs a program in a folder, and gives its exit code and its whole output as one text.
        param([string]$Command, [string[]]$Argument, [string]$Folder = $root)

        Push-Location -LiteralPath $Folder
        try {
            $output = @(& $Command @Argument 2>&1 | ForEach-Object { "$_" })
            [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output -join "`n" }
        }
        finally {
            Pop-Location
        }
    }

    function Get-LastLine {
        # The end of a tool's output, short enough for a failure message.
        param([string]$Text)

        (@($Text -split "`n" | Where-Object { $_.Trim() }) | Select-Object -Last 3) -join ' / '
    }

    function Invoke-Git {
        # Runs git in the repository and gives its output. A command that fails stops the check.
        param([string[]]$Argument, [int[]]$GoodExitCode = 0)

        & git -C $root @Argument
        if ($LASTEXITCODE -notin $GoodExitCode) { throw "git $($Argument -join ' ') ended with exit code $LASTEXITCODE." }
    }

    function Get-CommitPath {
        # The paths of all files in the commit that match a pattern.
        param([string]$Match = '.')

        if (-not $cache.Contains('paths')) {
            $cache['paths'] = @(Invoke-Git -Argument '-c', 'core.quotepath=off', 'ls-tree', '-r', '--name-only', $Sha)
        }

        $cache['paths'] | Where-Object { $_ -match $Match }
    }

    function Get-CommitFile {
        # The text of a file in the commit, or an empty text when the commit does not hold it.
        param([string]$Path)

        if (@(Get-CommitPath) -ccontains $Path) { @(Invoke-Git -Argument 'show', "${Sha}:$Path") -join "`n" } else { '' }
    }

    function Get-CommitCopy {
        # The folder of a fresh copy of the commit, outside the repository. It is made once.
        if (-not $cache.Contains('copy')) {
            $archive = Join-Path -Path $tempRoot -ChildPath 'commit.zip'
            $folder = Join-Path -Path $tempRoot -ChildPath 'commit'
            Invoke-Git -Argument 'archive', '--format=zip', '-o', $archive, $Sha
            Expand-Archive -LiteralPath $archive -DestinationPath $folder
            $cache['copy'] = $folder
        }

        $cache['copy']
    }

    function Get-WorkTreeProblem {
        # The scripts of build/ run from the working tree, so it must hold the commit under test.
        $head = & git -C $root rev-parse HEAD
        if ($head -ne $Sha) { "The working tree is at $head and not at $Sha." }
        $changes = @(Invoke-Git -Argument 'status', '--porcelain', '--', 'build')
        if ($changes.Count -gt 0) { "build/ has uncommitted changes: $($changes.Trim() -join ', ')." }
    }

    function Get-GitHub {
        # Reads one address of GitHub's API: the status, and the body as objects. It can only read.
        param([string]$Path)

        $output = @(& gh api --method GET --include $Path 2>$null)
        if ($output.Count -eq 0) { return [pscustomobject]@{ Status = 0; Body = $null } }

        $headerEnd = [Array]::IndexOf($output, '')
        $body = $headerEnd -ge 0 ? (($output | Select-Object -Skip ($headerEnd + 1)) -join "`n") : ''
        [pscustomobject]@{
            Status = [int]($output[0] -split ' ')[1]
            Body   = $body.Trim() ? ($body | ConvertFrom-Json -NoEnumerate) : $null
        }
    }

    function Get-GitHubList {
        # Reads every page of a list. An address that GitHub does not know is an empty list.
        param([string]$Path, [string]$Property)

        $separator = $Path.Contains('?') ? '&' : '?'
        for ($page = 1; ; $page++) {
            $answer = Get-GitHub -Path "$Path${separator}per_page=100&page=$page"
            if ($answer.Status -eq 404) { return }
            if ($answer.Status -ne 200) { throw "GitHub answered $($answer.Status) for $Path." }

            $items = @($Property ? $answer.Body.$Property : $answer.Body)
            $items
            if ($items.Count -lt 100) { return }
        }
    }

    # ---- CI's records and results ----

    function Get-CiRun {
        # The newest CI run of the commit. A pull request run tests a merge with the default branch, and not the commit
        # itself, so it does not count.
        if (-not $cache.Contains('ciRun')) {
            $path = "repos/$repository/actions/workflows/ci.yml/runs?head_sha=$Sha"
            $cache['ciRun'] = Get-GitHubList -Path $path -Property 'workflow_runs' |
                Where-Object { $_.event -ne 'pull_request' } |
                Sort-Object -Property run_started_at -Descending |
                Select-Object -First 1
        }

        $cache['ciRun']
    }

    function Get-RunJob {
        # The jobs of a workflow run, in its latest attempt or in all of them.
        param([object]$RunId, [ValidateSet('latest', 'all')][string]$Filter = 'latest')

        Get-GitHubList -Path "repos/$repository/actions/runs/$RunId/jobs?filter=$Filter" -Property 'jobs'
    }

    function Get-RunArtifact {
        # The names and states of the files that a workflow run kept.
        param([object]$RunId)

        if (-not $cache.Contains("artifacts-$RunId")) {
            $path = "repos/$repository/actions/runs/$RunId/artifacts"
            $cache["artifacts-$RunId"] = @(Get-GitHubList -Path $path -Property 'artifacts')
        }

        $cache["artifacts-$RunId"]
    }

    function Save-RunArtifact {
        # Downloads one artifact of a run into its own temporary folder, and gives that folder.
        param([object]$RunId, [string]$Name)

        $folder = Join-Path -Path $tempRoot -ChildPath "artifact-$RunId-$Name"
        if (-not (Test-Path -LiteralPath $folder)) {
            $arguments = @('run', 'download', "$RunId", '--repo', $repository, '--name', $Name, '--dir', $folder)
            $download = Invoke-Tool -Command 'gh' -Argument $arguments
            if ($download.ExitCode -ne 0) { throw "Artifact $Name of run $RunId cannot be downloaded." }
        }

        $folder
    }

    function Get-CiResult {
        # What one CI job left: its passed and other tests, its platform.json, and what is missing.
        param([string]$System)

        if ($cache.Contains("result-$System")) { return $cache["result-$System"] }

        $result = [pscustomobject]@{ Problem = @(); Passed = @(); NotPassed = @(); Platform = $null }
        $cache["result-$System"] = $result
        $run = Get-CiRun
        if (-not $run) {
            $result.Problem = @("There is no CI run of commit $Sha, so no $System results.")
            return $result
        }

        # A job that ran again kept its results under a higher attempt number.
        $artifact = Get-RunArtifact -RunId $run.id |
            Where-Object { $_.name -match "^results-test-$System-\d+$" } |
            Sort-Object -Property { [int]($_.name -split '-')[-1] } -Descending |
            Select-Object -First 1
        if (-not $artifact) {
            $result.Problem = @("CI run $($run.id) kept no $System results.")
            return $result
        }
        if ($artifact.expired) {
            $result.Problem = @("GitHub no longer keeps the $System results of CI run $($run.id).")
            return $result
        }

        $folder = Save-RunArtifact -RunId $run.id -Name $artifact.name
        $projects = @(Get-CommitPath -Match '^test/.+\.csproj$')
        if ($projects.Count -eq 0) { $result.Problem += 'The commit has no test project.' }
        foreach ($project in $projects) {
            $name = [IO.Path]::GetFileNameWithoutExtension($project)
            $projectFolder = Join-Path -Path $folder -ChildPath $name
            $file = (Test-Path -LiteralPath $projectFolder) ?
                (Get-ChildItem -LiteralPath $projectFolder -Recurse -File -Filter 'results.trx' | Select-Object -First 1) :
                $null
            if (-not $file) {
                $result.Problem += "The $System results hold no results.trx of $name."
                continue
            }

            $document = [Xml.XmlDocument]::new()
            $document.Load($file.FullName)
            $tests = @($document.GetElementsByTagName('UnitTestResult'))
            if ($tests.Count -eq 0) { $result.Problem += "The $System results of $name hold no test." }
            foreach ($test in $tests) {
                if ($test.GetAttribute('outcome') -ceq 'Passed') { $result.Passed += $test.GetAttribute('testName') }
                else { $result.NotPassed += $test.GetAttribute('testName') }
            }
        }

        $platformFile = Get-ChildItem -LiteralPath $folder -Recurse -File -Filter 'platform.json' | Select-Object -First 1
        if ($platformFile) { $result.Platform = Get-Content -LiteralPath $platformFile.FullName -Raw | ConvertFrom-Json }
        else { $result.Problem += "The $System results hold no platform.json." }

        $result
    }

    function Select-TestWithId {
        # The test names that carry an ID such as AC-3 or T-1. AC-3 does not match AC-31.
        param([string[]]$Name, [string]$Id)

        $Name | Where-Object { $_ -cmatch "(?<![\w-])$([regex]::Escape($Id))(?!\d)" }
    }

    # ---- Release records ----

    function Get-SecurityApproval {
        # The newest commit status of the security review.
        Get-GitHubList -Path "repos/$repository/commits/$Sha/statuses" |
            Where-Object { $_.context -ceq $approvalContext } |
            Sort-Object -Property created_at, id -Descending |
            Select-Object -First 1
    }

    function Get-FeedVersion {
        # The record of a package's release version on the feed, and GitHub's answer.
        param([string]$PackageId)

        $answer = Get-GitHub -Path "users/$owner/packages/nuget/$PackageId/versions?per_page=100"
        $version = $answer.Status -eq 200 ? ($answer.Body | Where-Object { $_.name -eq $releaseVersion }) : $null
        [pscustomobject]@{ Status = $answer.Status; Version = $version }
    }

    function Get-FeedProblem {
        # One line for each package whose release version cannot be seen on the feed.
        foreach ($id in $packageIds) {
            $found = Get-FeedVersion -PackageId $id
            if (-not $found.Version) { "The feed shows no $id $releaseVersion (GitHub answered $($found.Status))." }
        }
    }

    function Get-Workflow {
        # Every workflow of the commit: its file name and its content.
        foreach ($path in Get-CommitPath -Match '^\.github/workflows/[^/]+\.ya?ml$') {
            $json = (Get-CommitFile -Path $path) | & yq -p yaml -o json 'explode(.)' -
            [pscustomobject]@{
                Name    = Split-Path -Path $path -Leaf
                Content = ($json -join "`n") | ConvertFrom-Json -AsHashtable
            }
        }
    }

    function Get-PublishRuleProblem {
        # Only the publish job may write packages, and it waits in the environment for the owner alone.
        $publishJob = $null
        foreach ($workflow in Get-Workflow) {
            # The workflow's own token is the only secret that a workflow may use.
            $content = ConvertTo-Json -InputObject $workflow.Content -Depth 50
            if ($content -match '\$\{\{((?!\}\}).)*secrets\b(?!\.GITHUB_TOKEN\b)|"secrets"\s*:') { "$($workflow.Name) uses a secret other than GITHUB_TOKEN." }

            foreach ($jobName in $workflow.Content['jobs'].Keys) {
                $job = $workflow.Content['jobs'][$jobName]
                $isPublishJob = $workflow.Name -ceq 'release.yml' -and $jobName -ceq 'publish'
                if ($isPublishJob) { $publishJob = $job }

                # A job's own rights replace those of the workflow. With neither, the repository's setting decides.
                $rights = $job.Contains('permissions') ? $job['permissions'] : $workflow.Content['permissions']
                $canWrite = $rights -is [Collections.IDictionary] ?
                    ($rights['packages'] -eq 'write') :
                    ($null -eq $rights -or $rights -eq 'write-all')
                if ($canWrite -and -not $isPublishJob) { "Job $jobName of $($workflow.Name) can write packages." }
            }
        }

        if (-not $publishJob) { 'release.yml has no job named publish.' }
        else {
            $environment = $publishJob['environment']
            if ($environment -is [Collections.IDictionary]) { $environment = $environment['name'] }
            if ($environment -cne $publishEnvironment) {
                "The publish job of release.yml does not wait in the environment $publishEnvironment."
            }
        }

        $answer = Get-GitHub -Path "repos/$repository/environments/$publishEnvironment"
        if ($answer.Status -ne 200) {
            "The environment $publishEnvironment cannot be read (GitHub answered $($answer.Status))."
        }
        else {
            $rules = @($answer.Body.protection_rules | Where-Object { $_.type -eq 'required_reviewers' })
            $reviewers = @($rules | ForEach-Object { $_.reviewers } | ForEach-Object {
                    $_.type -eq 'User' ? $_.reviewer.login : "$($_.type) $($_.reviewer.name)"
                })
            if (($reviewers -join ', ') -cne $owner) {
                "The reviewers of $publishEnvironment are '$($reviewers -join ', ')' and not only $owner."
            }
        }
    }

    function Get-GateProblem {
        # The records that must exist before publishing.
        $run = Get-CiRun
        if (-not $run) { "There is no CI run of commit $Sha." }
        else {
            $jobs = @(Get-RunJob -RunId $run.id)
            foreach ($jobName in 'test-windows', 'test-linux') {
                $job = $jobs | Where-Object { $_.name -ceq $jobName }
                if (-not $job) { "CI run $($run.id) has no job $jobName." }
                elseif ($job.conclusion -ne 'success') { "CI job $jobName has the conclusion '$($job.conclusion)'." }
            }
        }

        $approval = Get-SecurityApproval
        if (-not $approval) { "Commit $Sha has no status $approvalContext." }
        else {
            $setBy = $approval.creator?.login
            if ($setBy -cne $owner) { "The newest status $approvalContext was set by '$setBy' and not by $owner." }
            if ($approval.state -ne 'success') { "The newest status $approvalContext is '$($approval.state)'." }
        }

        Get-PublishRuleProblem
    }

    # ---- Speed ----

    function Get-MadeUpRun {
        # A made-up speed run. Its result is the ratio to Microsoft.IdentityModel, and 1.30 is far over the limit.
        param([int]$Id, [string]$System = 'windows', [string]$CodeHash = 'this-code', [double]$Ratio = 1.0,
            [object[]]$Control = @(1.0, 1.0), [switch]$NoReport)

        [pscustomobject]@{
            Id         = $Id
            StartedAt  = [datetime]::new(2027, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddMinutes($Id)
            System     = $System
            CodeHash   = $CodeHash
            Operations = $NoReport ? @() : @($Control | ForEach-Object {
                    [pscustomobject]@{ LibraryMean = 1000 * $Ratio; MicrosoftMean = 1000; ControlRatio = $_ }
                })
        }
    }

    function ConvertTo-Measurement {
        # The number in a cell of a speed report, or $null when the cell holds no finite number above 0.
        param([string]$Text)

        $number = 0.0
        $isNumber = [double]::TryParse($Text, 'Float', [cultureinfo]::InvariantCulture, [ref]$number)
        $isNumber -and [double]::IsFinite($number) -and $number -gt 0 ? $number : $null
    }

    function Get-SpeedRun {
        # Every attempt of every speed.yml run, for each system, in the form that Select-SpeedRun takes. Only runs of
        # this repository's own code count, so none of a pull request and none of a fork. CodeHash comes from the run's
        # commit, and ReportedHash holds what the report says. A run of the release's code that cannot be read in full
        # stops the check. A run of other code never does, so what cannot be read of it is left out.
        #
        # Attempt n of a run keeps the artifact speed-<system>-<n>, which holds speed-<system>.csv. That file has one
        # line for each operation, with at least these columns: operation, supported (yes or no), libraryMeanNs,
        # microsoftMeanNs, controlRatio, microsoftVersion and codeHash. A value that was not measured is empty.
        #
        # The job speed-<system> writes it. When only some jobs of a run are repeated, GitHub lists the others in the new
        # attempt too, as copies with their old times. An attempt in which the job did not run is left out. An attempt in
        # which it ran and left no report is void, and so is one whose job is not listed.
        #
        # ExpiredAt is set when GitHub no longer keeps the report. After 90 days, the longest that GitHub keeps the files
        # of a public repository, it stops listing them. So a job that succeeded that long ago had a report, and lost it.
        param([string]$ReleaseHash)

        $numberColumns = 'libraryMeanNs', 'microsoftMeanNs', 'controlRatio'
        $ownRuns = Get-GitHubList -Path "repos/$repository/actions/workflows/speed.yml/runs" -Property 'workflow_runs' |
            Where-Object { $_.event -ne 'pull_request' -and $_.head_repository?.full_name -eq $repository }
        foreach ($run in $ownRuns) {
            & git -C $root cat-file -e "$($run.head_sha)^{commit}" 2>$null
            if ($LASTEXITCODE -ne 0) { throw "This clone does not hold commit $($run.head_sha) of speed run $($run.id). Fetch it first." }
            $commitHash = Get-SpeedCodeHash -Commit $run.head_sha -RepositoryPath $root
            if (-not $commitHash) { throw "Commit $($run.head_sha) of speed run $($run.id) has no code hash." }
            $isReleaseCode = $commitHash -eq $ReleaseHash
            if ($isReleaseCode -and -not ($run.run_attempt -ge 1)) { throw "Speed run $($run.id) states no attempt." }

            for ($attempt = 1; $attempt -le $run.run_attempt; $attempt++) {
                $record = Get-GitHub -Path "repos/$repository/actions/runs/$($run.id)/attempts/$attempt"
                if ($isReleaseCode -and ($record.Status -ne 200 -or $record.Body.run_started_at -isnot [datetime])) {
                    throw "Attempt $attempt of speed run $($run.id) cannot be read."
                }
                $jobs = $isReleaseCode ?
                    @(Get-GitHubList -Path "repos/$repository/actions/runs/$($run.id)/attempts/$attempt/jobs" -Property 'jobs') :
                    @()

                foreach ($system in $systems) {
                    try {
                        $name = "speed-$system-$attempt"
                        $artifact = Get-RunArtifact -RunId $run.id | Where-Object { $_.name -ceq $name }
                        $job = $jobs | Where-Object { $_.name -ceq "speed-$system" } | Select-Object -First 1
                        if (-not $artifact -and $job -and $record.Body.status -eq 'completed') {
                            # A job without a runner never started, and one that ended before the attempt began is a copy.
                            $isCopy = $job.completed_at -and $job.completed_at -lt $record.Body.run_started_at
                            if (-not $job.runner_id -or $isCopy) { continue }
                        }

                        $expiredAt = $null
                        if ($artifact) {
                            if ($artifact.expired) { $expiredAt = $artifact.expires_at ?? $record.Body.run_started_at.AddDays(90) }
                        }
                        elseif ($job -and $job.conclusion -eq 'success') {
                            $lastDay = $record.Body.run_started_at.AddDays(90)
                            if ($lastDay -le [datetime]::UtcNow) { $expiredAt = $lastDay }
                        }

                        $rows = @()
                        if ($artifact -and -not $expiredAt) {
                            $folder = Save-RunArtifact -RunId $run.id -Name $name
                            $rows = @(Import-Csv -LiteralPath (Join-Path -Path $folder -ChildPath "speed-$system.csv"))
                            # Only a run without a report is void. A report without a line is not readable.
                            if ($rows.Count -eq 0) { throw "The report $name of speed run $($run.id) holds no line." }
                        }

                        [pscustomobject]@{
                            Id           = "$($run.id) attempt $attempt"
                            StartedAt    = $record.Body.run_started_at
                            System       = $system
                            CodeHash     = $commitHash
                            ReportedHash = @($rows | ForEach-Object { $_.codeHash } | Sort-Object -Unique)
                            IsFinished   = $record.Body.status -eq 'completed'
                            ExpiredAt    = $expiredAt
                            Operations   = @($rows | ForEach-Object {
                                    $row = $_
                                    [pscustomobject]@{
                                        Operation        = $row.operation
                                        Supported        = $row.supported
                                        LibraryMean      = ConvertTo-Measurement -Text $row.libraryMeanNs
                                        MicrosoftMean    = ConvertTo-Measurement -Text $row.microsoftMeanNs
                                        ControlRatio     = ConvertTo-Measurement -Text $row.controlRatio
                                        MicrosoftVersion = $row.microsoftVersion
                                        Unreadable       = @($numberColumns | Where-Object {
                                                $row.$_ -and $null -eq (ConvertTo-Measurement -Text $row.$_)
                                            })
                                    }
                                })
                        }
                    }
                    catch { if ($isReleaseCode) { throw } }
                }
            }
        }
    }

    function Get-SpeedProblem {
        # What keeps the release from being within the speed limits on both systems.
        if (-not (Get-CommitFile -Path '.github/workflows/speed.yml')) {
            "Commit $Sha has no .github/workflows/speed.yml, so no speed was measured."
            return
        }

        $codeHash = Get-SpeedCodeHash -Commit $Sha -RepositoryPath $root
        if (-not $codeHash) {
            'Get-SpeedCodeHash gives no hash for the commit.'
            return
        }

        $limited = @(
            foreach ($algorithm in 'ES384', 'ES512', 'ML-DSA-65', 'ML-DSA-87') { "make $algorithm"; "check $algorithm" }
            'check RS256', 'check PS256', 'open and check encrypted'
        )
        $recorded = @('make encrypted', 'sign through OpenBao', 'check DPoP proof')
        $versions = [xml](Get-CommitFile -Path 'Directory.Packages.props')
        $usedVersion = $versions.SelectSingleNode("//PackageVersion[@Include='Microsoft.IdentityModel.JsonWebTokens']").Version

        $runs = @(Get-SpeedRun -ReleaseHash $codeHash)
        $supported = @()
        $judged = @()
        foreach ($system in $systems) {
            foreach ($run in $runs | Where-Object { $_.System -eq $system }) {
                foreach ($hash in $run.ReportedHash | Where-Object { $_ -ne $run.CodeHash -and $codeHash -in $_, $run.CodeHash }) {
                    "Speed run $($run.Id) on $system reports the code '$hash', and the code of its commit is '$($run.CodeHash)'."
                }
                if ($run.CodeHash -eq $codeHash -and -not $run.IsFinished) { "Speed run $($run.Id) on $system is not finished." }
            }

            # The first valid run counts (AD-32). A report that GitHub no longer keeps could have been that run, and could
            # have been over the limit. Nobody can tell, so the strictest reading that still allows a release is this:
            # - It never counts as a pass, and it adds to the 3 void runs, because it could have been void too.
            # - A run that started while the report could still be read may be a repeat of a failure, so it does not
            #   count either. The first valid run that started after the report expired counts instead.
            # - The first valid run that can still be read has to be within the limit as well, as a known failure stays.
            # A report that expired after an earlier valid run changes nothing, because that earlier run counts.
            $candidates = @($runs | Where-Object { $_.System -eq $system -and $_.CodeHash -eq $codeHash })
            $expired = @($candidates | Where-Object { $_.ExpiredAt })
            $firstChoice = Select-SpeedRun -Run $candidates -CodeHash $codeHash -System $system
            $choice = $firstChoice
            while ($choice -and $choice.Run -and @($expired | Where-Object {
                        $_.StartedAt -lt $choice.Run.StartedAt -and $choice.Run.StartedAt -lt $_.ExpiredAt
                    }).Count -gt 0) {
                $candidates = @($candidates | Where-Object { $_.Id -ne $choice.Run.Id })
                $choice = Select-SpeedRun -Run $candidates -CodeHash $codeHash -System $system
            }

            if ($null -eq $choice -or $null -eq $choice.Run) {
                $voidCount = $null -eq $choice ? 0 : $choice.VoidCount
                "There is no valid speed run of this code on $system. Void runs: $voidCount. After 3 the release halts."
                foreach ($run in $expired) {
                    "Measure the speed on $system again: GitHub no longer keeps the report of speed run $($run.Id), which could " +
                    "have been over the limit. Only a run that started after $($run.ExpiredAt.ToString('u')) can replace it."
                }
            }
            foreach ($counted in @($firstChoice, $choice) | Where-Object { $_ -and $_.Run } | Sort-Object -Property { $_.Run.Id } -Unique) {
                $judged += [pscustomobject]@{ System = $system; Choice = $counted }
            }
        }

        foreach ($judgment in $judged) {
            $system = $judgment.System
            $choice = $judgment.Choice
            $id = "Speed run $($choice.Run.Id) on $system"
            if ($choice.VoidCount -ge 3) { "$id came after $($choice.VoidCount) void runs. After 3 the release halts." }
            foreach ($row in $choice.Run.Operations) {
                if ($row.Operation -cnotin $limited + $recorded) { "$id has a line for the unknown operation '$($row.Operation)'." }
                foreach ($column in $row.Unreadable) { "$id has no usable number in $column for '$($row.Operation)'." }
            }
            foreach ($operation in $limited + $recorded) {
                $rows = @($choice.Run.Operations | Where-Object { $_.Operation -ceq $operation })
                if ($rows.Count -ne 1) {
                    "$id has $($rows.Count) lines for '$operation' and not 1."
                    continue
                }
                $row = $rows[0]
                if ($row.MicrosoftVersion -ne $usedVersion) {
                    "$id measured '$operation' against version $($row.MicrosoftVersion) and not $usedVersion."
                }
                if ($row.Supported -cne 'yes') {
                    # Only ML-DSA may be missing from a system, and the report has to say so.
                    if ($row.Supported -cne 'no' -or $operation -notlike '*ML-DSA*') { "$id says '$($row.Supported)' for the support of '$operation'." }
                    continue
                }

                $supported += $operation
                # The limit counts only where Microsoft.IdentityModel can do the same (decision A-1), and it opens A256GCM
                # tokens on Windows only. So on Linux that one row may lack both the Microsoft time and the control ratio.
                # With either of them it is judged like every other limited row. A missing number is $null here, and so is
                # a cell that holds something else, but the loop over Unreadable has already reported the second.
                $isCompared = $operation -cin $limited
                if ($system -eq 'linux' -and $operation -ceq 'open and check encrypted') {
                    $isCompared = $null -ne $row.MicrosoftMean -or $null -ne $row.ControlRatio
                }
                if ($isCompared -and $null -eq $row.ControlRatio) { "$id has no control ratio for '$operation'." }
                if ($null -eq $row.LibraryMean) { "$id has no mean time for '$operation'." }
                elseif ($isCompared) {
                    if ($null -eq $row.MicrosoftMean) {
                        "$id has no mean time of Microsoft.IdentityModel for '$operation'."
                        continue
                    }
                    $ratio = $row.LibraryMean / $row.MicrosoftMean
                    if (-not ($ratio -le 1.10)) { "$id is at $($ratio.ToString('0.000')) for '$operation', over 1.10." }
                }
            }
        }

        foreach ($operation in $limited | Where-Object { $_ -like '*ML-DSA*' -and $_ -cnotin $supported }) {
            "No system measured '$operation'."
        }
    }

    # ---- Packages and dependencies ----

    function Get-PublicApi {
        # The name of an assembly, its public types, and the names of their visible members.
        param([byte[]]$Assembly)

        $reader = [Reflection.PortableExecutable.PEReader]::new([IO.MemoryStream]::new($Assembly))
        try {
            $metadata = [Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($reader)
            $api = [pscustomobject]@{
                Name      = $metadata.GetString($metadata.GetAssemblyDefinition().Name)
                Namespace = @()
                Member    = @()
            }
            foreach ($typeHandle in $metadata.TypeDefinitions) {
                $type = $metadata.GetTypeDefinition($typeHandle)
                $visibility = $type.Attributes -band [Reflection.TypeAttributes]::VisibilityMask
                if ("$visibility" -notin 'Public', 'NestedPublic', 'NestedFamily', 'NestedFamORAssem') { continue }

                $api.Member += $metadata.GetString($type.Name)
                if ("$visibility" -eq 'Public') { $api.Namespace += $metadata.GetString($type.Namespace) }
                foreach ($methodHandle in $type.GetMethods()) {
                    $method = $metadata.GetMethodDefinition($methodHandle)
                    $access = $method.Attributes -band [Reflection.MethodAttributes]::MemberAccessMask
                    if ("$access" -in 'Public', 'Family', 'FamORAssem') { $api.Member += $metadata.GetString($method.Name) }
                }
                foreach ($fieldHandle in $type.GetFields()) {
                    $field = $metadata.GetFieldDefinition($fieldHandle)
                    $access = $field.Attributes -band [Reflection.FieldAttributes]::FieldAccessMask
                    if ("$access" -in 'Public', 'Family', 'FamORAssem') { $api.Member += $metadata.GetString($field.Name) }
                }
            }

            $api
        }
        finally {
            $reader.Dispose()
        }
    }

    function Get-BuiltPackage {
        # Every package in artifacts/packages: its details, its files, and the public surface of its assembly.
        if ($cache.Contains('packages')) { return $cache['packages'] }

        $packages = foreach ($file in Get-ChildItem -Path (Join-Path -Path $root -ChildPath 'artifacts/packages/*.nupkg')) {
            $files = [ordered]@{}
            $archive = [IO.Compression.ZipFile]::OpenRead($file.FullName)
            try {
                foreach ($entry in $archive.Entries) {
                    $buffer = [IO.MemoryStream]::new()
                    $stream = $entry.Open()
                    try { $stream.CopyTo($buffer) } finally { $stream.Dispose() }
                    $files[$entry.FullName] = $buffer.ToArray()
                }
            }
            finally {
                $archive.Dispose()
            }

            $nuspec = [Xml.XmlDocument]::new()
            $nuspec.Load([IO.MemoryStream]::new($files[@($files.Keys -like '*.nuspec')[0]]))
            [pscustomobject]@{
                FileName = $file.Name
                Metadata = @($nuspec.DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'metadata' })[0]
                Files    = $files
                Api      = @($files.Keys -match '^lib/.+\.dll$' | ForEach-Object { Get-PublicApi -Assembly $files[$_] })
            }
        }

        $cache['packages'] = @($packages)
        $cache['packages']
    }

    function Get-MissingPackageProblem {
        # There must be packages, or a check of all packages would check nothing.
        if (@(Get-BuiltPackage).Count -eq 0) {
            'There is no package in artifacts/packages. Run: dotnet pack -c Release -o artifacts/packages'
        }
    }

    function Get-PackageDetail {
        # One detail of a package as text, or an empty text when the package does not state it.
        param([object]$Package, [string]$Name)

        $node = $Package.Metadata.ChildNodes | Where-Object { $_.LocalName -eq $Name } | Select-Object -First 1
        $node ? $node.InnerText : ''
    }

    function Get-DirectDependency {
        # Every direct dependency of the commit: NuGet and npm packages, .NET tools, and actions with the commit they are pinned to.
        foreach ($path in Get-CommitPath -Match '(\.csproj|\.props|\.targets)$') {
            $document = [xml](Get-CommitFile -Path $path)
            foreach ($node in $document.SelectNodes('//*') | Where-Object { $_.LocalName -in 'PackageVersion', 'GlobalPackageReference', 'PackageReference' }) {
                # A version is an attribute or a child element. A PackageReference without one takes that of its PackageVersion.
                $versions = @($node.SelectNodes('@*|*') | Where-Object { $_.LocalName -in 'Version', 'VersionOverride' } | ForEach-Object { ($_.Value ?? $_.InnerText).Trim() })
                if ($versions.Count -eq 0 -and $node.LocalName -ne 'PackageReference') { $versions = @('') }
                foreach ($version in $versions) {
                    [pscustomobject]@{ Kind = 'NuGet'; Name = $node.GetAttribute('Include'); Version = $version; Pin = '' }
                }
            }
        }

        # A tool is a NuGet package too. Its own kind keeps it from standing in for the packages of the projects.
        foreach ($path in Get-CommitPath -Match '(^|/)dotnet-tools\.json$') {
            $tools = (Get-CommitFile -Path $path | ConvertFrom-Json -AsHashtable)['tools']
            foreach ($name in $tools.Keys) {
                # A tool that may roll forward can run on a .NET version that nobody chose, so it counts as not pinned.
                $version = $tools[$name]['rollForward'] ? '' : $tools[$name]['version']
                [pscustomobject]@{ Kind = 'NuGet tool'; Name = $name; Version = $version; Pin = '' }
            }
        }

        foreach ($path in Get-CommitPath -Match '(^|/)package\.json$') {
            $project = Get-CommitFile -Path $path | ConvertFrom-Json -AsHashtable
            $lock = Get-CommitFile -Path ($path -replace 'package\.json$', 'package-lock.json') | ConvertFrom-Json -AsHashtable
            foreach ($group in 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies') {
                if (-not $project.Contains($group)) { continue }
                foreach ($name in $project[$group].Keys) {
                    [pscustomobject]@{ Kind = 'npm'; Name = $name; Version = ${lock}?['packages']?["node_modules/$name"]?['version']; Pin = '' }
                }
            }
        }

        $actions = foreach ($path in Get-CommitPath -Match '^\.github/(workflows|actions)/.+\.ya?ml$') {
            foreach ($line in (Get-CommitFile -Path $path) -split "`n" -match '^\s*(-\s+)?uses:\s*[^.\s]') {
                $isPinned = $line -match 'uses:\s*(?<name>[\w.-]+/[\w.-]+)(/[\w./-]+)?@(?<pin>[0-9a-f]{40})\s+#\s*v?(?<version>\d+\.\d+\.\d+)\s*$'
                $isPinned ?
                    [pscustomobject]@{ Kind = 'action'; Name = $Matches.name; Version = $Matches.version; Pin = $Matches.pin } :
                    [pscustomobject]@{ Kind = 'action'; Name = $line.Trim(); Version = ''; Pin = '' }
            }
        }
        $actions | Sort-Object -Property Name, Version, Pin -Unique
    }

    function Get-BuildSettingProblem {
        # Each setting of the commit that touches analysis, warnings or the severity of a rule has to be approved here.
        # A setting that needs to change is added here first, so that a person has looked at it.
        $touches = 'Analy|Warn|Rule|Severity|Suppress|Diagnos|CodeStyle|CodeQuality|Documentation|EditorConfig|ResponseFile|' +
            'CompilerArg|^Csc|^Features$|^EnableDefault\w*Items$|^Import|^Sdk$|^UsingTask$'
        $approved = [ordered]@{
            'AnalysisLevel'                                                                     = '11\.0'
            'AnalysisMode'                                                                      = 'Recommended|All'
            'AnalysisModeSecurity'                                                              = 'All'
            'EnableNETAnalyzers|RunAnalyzers|RunAnalyzersDuringBuild|EnforceCodeStyleInBuild'   = 'true'
            'TreatWarningsAsErrors|CodeAnalysisTreatWarningsAsErrors|GenerateDocumentationFile' = 'true'
            'WarningsAsErrors'                                                                  = '[\w;, $()]*'
            # Only about how the build reads what an outside program prints.
            'IgnoreStandardErrorWarningFormat'                                                  = 'true'
            'Sdk'                                                                               = 'Microsoft\.NET\.Sdk(\.Razor|\.Web)?'
            'Import'                                                                            = [regex]::Escape(
                "`$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '`$(MSBuildThisFileDirectory)../'))")
        }
        foreach ($path in Get-CommitPath -Match '\.(\w*proj|projitems|props|targets|user)$') {
            # An element without text, such as an Import, says what it does in its attributes. A task names the setting
            # that it writes in PropertyName or ItemName.
            foreach ($node in ([xml](Get-CommitFile -Path $path)).SelectNodes('//*|//@*') | Where-Object {
                    $_.LocalName -match $touches -or ($_.LocalName -in 'PropertyName', 'ItemName' -and $_.Value -match $touches) }) {
                # Value is the text of an attribute, and an element has none.
                $value = ($node.Value ?? $node.InnerText).Trim()
                if (-not $value) { $value = @($node.SelectNodes('@*') | Where-Object { $_.Name -notin 'Condition', 'Label' } | ForEach-Object { $_.Value }) -join ' ' }
                $isApproved = @($approved.Keys | Where-Object { $node.LocalName -match "^($_)$" -and $value -match "^($($approved[$_]))$" }).Count -gt 0
                if (-not $isApproved) { "$path has the setting $($node.LocalName) with '$value', which is not approved." }
            }
        }

        # Style options may have any value, because the severity of their rule is a setting of its own.
        $styleOption = '^((csharp|dotnet_(style|sort|separate|naming))_\S+|root|charset|indent_style|indent_size|tab_width|' +
            'end_of_line|insert_final_newline|trim_trailing_whitespace|max_line_length)$'
        foreach ($path in Get-CommitPath -Match '\.editorconfig$') {
            $section = ''
            foreach ($line in (Get-CommitFile -Path $path) -split "`n" -notmatch '^\s*([#;].*)?$') {
                if ($line -match '^\s*\[(?<section>.*)\]\s*([#;].*)?$') {
                    $section = $Matches.section
                    continue
                }
                $isSetting = $line -match '^\s*(?<key>[\w.-]+)\s*[=:]\s*(?<value>.*?)\s*([#;].*)?$'
                $key, $value = $isSetting ? $Matches.key, $Matches.value : '', ''
                $isApproved = $key -match $styleOption -or
                    ($key -match '^dotnet_(analyzer_)?diagnostic\.([\w-]+\.)?severity$' -and $value -in 'warning', 'error') -or
                    "[$section] $key = $value" -ceq '[test/**/*Tests.cs] dotnet_diagnostic.CA1707.severity = none'
                if (-not $isApproved) { "$path has the line '$($line.Trim())' under [$section], which is not approved." }
            }
        }

        foreach ($path in Get-CommitPath -Match '\.(ruleset|globalconfig|rsp)$') { "$path is not approved." }

        # Code may turn a rule off for one place, and never for a whole assembly or module.
        foreach ($path in Get-CommitPath -Match '\.cs$') {
            if ((Get-CommitFile -Path $path) -match '\[\s*(assembly|module)\s*:[^\]]*SuppressMessage') { "$path turns a rule off for a whole assembly or module." }
        }
    }

    function Get-ProjectProperty {
        # The values that a release build of a project in the copy of the commit really uses.
        param([string]$Project, [string[]]$Name)

        $arguments = @('msbuild', $Project, '-p:Configuration=Release') + ($Name | ForEach-Object { "-getProperty:$_" })
        $evaluation = Invoke-Tool -Command 'dotnet' -Argument $arguments -Folder (Get-CommitCopy)
        if ($evaluation.ExitCode -ne 0) { throw "$Project cannot be evaluated: $(Get-LastLine -Text $evaluation.Output)" }
        ($evaluation.Output | ConvertFrom-Json).Properties
    }

    function Get-RenovateProblem {
        # What renovate.json holds beyond the approved settings, and what it lacks. Each setting becomes one line, with
        # its names in alphabetical order, and a rule or a manager is approved as a whole.
        $lines = @(
            $settings = Get-CommitFile -Path 'renovate.json' | ConvertFrom-Json -AsHashtable
            if ($settings -isnot [Collections.IDictionary]) { 'no settings' }
            else {
                foreach ($name in $settings.Keys) {
                    if (@($settings[$name]).Count -eq 0) { "${name}: nothing" }
                    foreach ($item in $settings[$name]) {
                        $text = $item -is [Collections.IDictionary] ?
                            (($item.Keys | Where-Object { $_ -cne 'description' } | Sort-Object | ForEach-Object {
                                    "$_=$(ConvertTo-Json -InputObject $item[$_] -Depth 20 -Compress)"
                                }) -join ' ') :
                            (ConvertTo-Json -InputObject $item -Depth 20 -Compress)
                        "${name}: $text"
                    }
                }
            }
        )
        $needed = [ordered]@{
            'the schema'                          = '\$schema: "https://docs\.renovatebot\.com/renovate-schema\.json"'
            'the base preset'                     = 'extends: "config:recommended"'
            'pinned action digests'               = 'extends: "helpers:pinGitHubActionDigests(ToSemver)?"'
            'grouping of Microsoft.IdentityModel' = 'packageRules: groupName="[\w. ]+" matchPackageNames=\["Microsoft\.IdentityModel\.\*{1,2}"\]'
        }
        $allowed = @(
            'description: ".*"'
            # The base preset leaves out the npm and Node files under test/. This brings them back.
            'ignorePresets: ":ignoreModulesAndTests"'
            # The .NET SDK stays below 12.
            'packageRules: allowedVersions="<12" matchDatasources=\["dotnet-version"\]'
            # The OpenBao download, which no built-in manager knows.
            'customManagers: customType="regex" datasourceTemplate="github-releases" depNameTemplate="openbao/openbao"' +
            '( extractVersionTemplate="[^"]*")? managerFilePatterns=\["[^"]*openbao[^"]*"\] matchStrings=\["([^"\\]|\\.)*"\]'
        )
        foreach ($line in $lines) {
            if (@(@($needed.Values) + $allowed | Where-Object { $line -cmatch "^($_)$" }).Count -eq 0) { "renovate.json has a setting that is not approved: $line." }
        }
        foreach ($name in $needed.Keys) {
            if (@($lines -cmatch "^($($needed[$name]))$").Count -eq 0) { "renovate.json lacks the setting for $name." }
        }
    }

    function Read-Registry {
        # Reads an address of a public registry. A failure names the address.
        param([string]$Address)

        try { Invoke-RestMethod -Uri $Address -TimeoutSec 60 -MaximumRetryCount 2 -RetryIntervalSec 5 }
        catch { throw "The registry cannot be read at ${Address}: $($_.Exception.Message)" }
    }

    function Get-RegistryState {
        # What the public registry says about a dependency: its latest stable version, license and deprecation.
        param([object]$Dependency)

        $isStable = { $_ -match '^\d+(\.\d+){1,3}$' }
        switch ($Dependency.Kind) {
            { $_ -in 'NuGet', 'NuGet tool' } {
                $index = Read-Registry -Address "https://api.nuget.org/v3/registration5-gz-semver2/$($Dependency.Name.ToLowerInvariant())/index.json"
                $entries = foreach ($page in $index.items) {
                    # A long list keeps its pages at their own addresses.
                    $content = $page.PSObject.Properties.Name -contains 'items' ? $page : (Read-Registry -Address $page.'@id')
                    $content.items.catalogEntry
                }
                $used = $entries | Where-Object { $_.version -eq $Dependency.Version }
                $listed = @($entries | Where-Object { $_.listed } | ForEach-Object { ($_.version -split '\+')[0] })
                [pscustomobject]@{
                    Latest       = $listed | Where-Object $isStable | Sort-Object -Property { [version]$_ } | Select-Object -Last 1
                    License      = $used ? $used.licenseExpression : ''
                    IsDeprecated = $used -and $used.PSObject.Properties.Name -contains 'deprecation'
                    # Severity 0 is Low and 1 is Moderate. Anything else counts as High or Critical.
                    HasAdvisory  = $used -and $used.PSObject.Properties.Name -contains 'vulnerabilities' -and
                        @($used.vulnerabilities | Where-Object { $_.severity -notin '0', '1' }).Count -gt 0
                }
            }
            'npm' {
                $package = Read-Registry -Address "https://registry.npmjs.org/$($Dependency.Name.Replace('/', '%2F'))"
                $used = $package.versions.($Dependency.Version)
                [pscustomobject]@{
                    Latest       = $package.versions.PSObject.Properties.Name | Where-Object $isStable |
                        Sort-Object -Property { [version]$_ } | Select-Object -Last 1
                    License      = $used.PSObject.Properties.Name -contains 'license' ? $used.license : ''
                    IsDeprecated = $used.PSObject.Properties.Name -contains 'deprecated'
                }
            }
            'action' {
                $releases = Get-GitHubList -Path "repos/$($Dependency.Name)/releases"
                $latest = $releases |
                    Where-Object { -not $_.draft -and -not $_.prerelease -and $_.tag_name -match '^v?\d+\.\d+\.\d+$' } |
                    Sort-Object -Property { [version]($_.tag_name -replace '^v') } | Select-Object -Last 1
                if (-not $latest) { throw "GitHub lists no release of $($Dependency.Name)." }
                $commit = Get-GitHub -Path "repos/$($Dependency.Name)/commits/$($latest.tag_name)"
                if ($commit.Status -ne 200) { throw "GitHub cannot show $($latest.tag_name) of $($Dependency.Name)." }
                [pscustomobject]@{ Latest = $latest.tag_name -replace '^v'; Pin = $commit.Body.sha }
            }
        }
    }
}

AfterAll {
    foreach ($name in $toolSettings.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousSettings[$name])
    }
    [Console]::OutputEncoding = $previousEncoding

    try { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
    catch { Write-Warning "The temporary folder $tempRoot could not be removed: $($_.Exception.Message)" }
}

Describe 'Release checks' {
    # ---- AC-47: which speed run counts, shown with made-up runs. Get-MadeUpRun takes the values of each run. ----

    It 'AC-47: <Name>' -Tag 'Gate' -ForEach @(
        @{
            Name     = 'a later pass does not replace an earlier failure'
            Runs     = @{ Id = 2 }, @{ Id = 1; Ratio = 1.3 }
            Expected = 'run 1 after 0 void'
        }
        @{
            Name     = 'a run with a control above 1.03 is void and is skipped'
            Runs     = @{ Id = 1; Control = 1.0, 1.031 }, @{ Id = 2 }
            Expected = 'run 2 after 1 void'
        }
        @{
            Name     = 'a run with a control below 0.97 is void and is skipped'
            Runs     = @{ Id = 1; Control = 0.969, 1.0 }, @{ Id = 2 }
            Expected = 'run 2 after 1 void'
        }
        @{
            Name     = 'controls of exactly 0.97 and 1.03 are valid'
            Runs     = @{ Id = 1; Control = 0.97, 1.03 }, @{ Id = 2 }
            Expected = 'run 1 after 0 void'
        }
        @{
            Name     = 'a run that left no report is void and is skipped'
            Runs     = @{ Id = 1; NoReport = $true }, @{ Id = 2 }
            Expected = 'run 2 after 1 void'
        }
        @{
            Name     = 'an operation without a control does not make a run void'
            Runs     = @{ Id = 1; Control = 1.0, $null }, @{ Id = 2 }
            Expected = 'run 1 after 0 void'
        }
        @{
            Name     = 'a failure that follows a void run still counts'
            Runs     = @{ Id = 1; Control = 1.0, 1.2 }, @{ Id = 2; Ratio = 1.3 }, @{ Id = 3 }
            Expected = 'run 2 after 1 void'
        }
        @{
            Name     = 'a run of other code is ignored'
            Runs     = @{ Id = 1; CodeHash = 'other-code' }, @{ Id = 2; CodeHash = 'other-code'; NoReport = $true }, @{ Id = 3 }
            Expected = 'run 3 after 0 void'
        }
        @{
            Name     = 'a run on the other system is ignored'
            Runs     = @{ Id = 1; System = 'linux' }, @{ Id = 2 }
            Expected = 'run 2 after 0 void'
        }
        @{
            Name     = 'three void runs leave no run to count'
            Runs     = @{ Id = 1; NoReport = $true }, @{ Id = 2; Control = 1.0, 1.1 }, @{ Id = 3; Control = 0.5, 1.0 }
            Expected = 'no run after 3 void'
        }
    ) {
        $madeUpRuns = @($Runs | ForEach-Object { Get-MadeUpRun @_ })

        $choice = Select-SpeedRun -Run $madeUpRuns -CodeHash 'this-code' -System 'windows'

        $answer = if ($null -eq $choice) { 'no answer' }
        elseif ($null -eq $choice.Run) { "no run after $($choice.VoidCount) void" }
        else { "run $($choice.Run.Id) after $($choice.VoidCount) void" }
        $answer | Should-BeString $Expected -CaseSensitive
    }

    It 'AC-47: the code hash changes with the measured code and with nothing else' -Tag 'Gate' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'code'
        $git = @('-C', $folder, '-c', 'user.name=Test', '-c', 'user.email=test@example.test', '-c', 'commit.gpgsign=false')
        $measured = @('src/Code.cs', 'perf/Speed.cs', 'Directory.Packages.props', 'global.json')
        New-Item -ItemType Directory -Path $folder | Out-Null
        & git -C $folder init --quiet
        $hashes = foreach ($changed in @('start') + $measured + @('README.md')) {
            foreach ($path in $measured + @('README.md')) {
                $file = Join-Path -Path $folder -ChildPath $path
                New-Item -ItemType Directory -Path (Split-Path -Path $file) -Force | Out-Null
                Set-Content -LiteralPath $file -Value ($path -eq $changed ? 'changed' : 'same')
            }
            & git @git add --all
            & git @git commit --quiet --message $changed
            [pscustomobject]@{ Changed = $changed; Hash = Get-SpeedCodeHash -Commit (& git @git rev-parse HEAD) -RepositoryPath $folder }
        }

        $different = @($hashes | Where-Object { $_.Hash -ne $hashes[0].Hash } | ForEach-Object { $_.Changed })

        ($different -join ' ') | Should-BeString ($measured -join ' ') -CaseSensitive
    }

    It 'AC-47: the first valid speed run of each system is within the limits' -Tag 'Gate' {
        $problems = @(Get-SpeedProblem)

        ($problems -join ' ') | Should-BeEmptyString
    }

    # ---- Packages, license and platform ----

    It 'AC-52: the packages identify ValhallaTech' -Tag 'Repo' {
        $problems = @(
            Get-MissingPackageProblem
            $packages = @(Get-BuiltPackage)
            $ids = @($packages | ForEach-Object { Get-PackageDetail -Package $_ -Name 'id' } | Sort-Object)
            if (($ids -join ', ') -cne ($packageIds -join ', ')) { "The package IDs are '$($ids -join ', ')'." }
            $logo = Join-Path -Path (Get-CommitCopy) -ChildPath 'assets/valhallatech-logo.png'
            if (-not (Test-Path -LiteralPath $logo)) { 'The commit has no assets/valhallatech-logo.png.' }

            foreach ($package in $packages) {
                $id = Get-PackageDetail -Package $package -Name 'id'
                $source = $package.Metadata.ChildNodes | Where-Object { $_.LocalName -eq 'repository' }
                $expected = [ordered]@{
                    version    = $releaseVersion, (Get-PackageDetail -Package $package -Name 'version')
                    project    = $repositoryUrl, (Get-PackageDetail -Package $package -Name 'projectUrl')
                    repository = $repositoryUrl, ($source ? $source.GetAttribute('url') : '')
                    commit     = $Sha, ($source ? $source.GetAttribute('commit') : '')
                    assembly   = $id, (($package.Api | ForEach-Object { $_.Name }) -join ', ')
                }
                foreach ($detail in $expected.Keys) {
                    $want, $have = $expected[$detail]
                    if ($have -cne $want) { "The $detail of $id is '$have' and not '$want'." }
                }

                if ((Get-PackageDetail -Package $package -Name 'authors') -cnotmatch 'ValhallaTech') {
                    "The authors of $id do not name ValhallaTech."
                }
                foreach ($node in $package.Metadata.ChildNodes | Where-Object { $_.LocalName -ne 'copyright' }) {
                    if ($node.OuterXml -match 'scottbrady|Scott Brady') { "The $($node.LocalName) of $id names upstream." }
                }
                foreach ($namespace in $package.Api | ForEach-Object { $_.Namespace } | Sort-Object -Unique) {
                    if ($namespace -cnotmatch '^ValhallaTech\.Security\.IdentityModel(\.|$)') {
                        "$id has a public type in the namespace '$namespace'."
                    }
                }

                $icon = $package.Files[(Get-PackageDetail -Package $package -Name 'icon')]
                if (-not $icon) { "$id has no icon." }
                else {
                    # A PNG starts with a fixed signature. Its width and height follow at bytes 16 and 20.
                    $isPng = [Convert]::ToHexString($icon, 0, 8) -eq '89504E470D0A1A0A'
                    $width, $height = 16, 20 | ForEach-Object { [Convert]::ToInt32([Convert]::ToHexString($icon, $_, 4), 16) }
                    if (-not $isPng -or $width -lt 128 -or $height -lt 128) { "The icon of $id is not a PNG of 128 x 128 or more." }
                    $iconHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$icon))
                    if ((Test-Path -LiteralPath $logo) -and $iconHash -ne (Get-FileHash -LiteralPath $logo).Hash) {
                        "The icon of $id is not the supplied logo."
                    }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-53: the license duties are met' -Tag 'Repo' {
        # The last commit before the rename. A file comes from upstream when the history leads back to a file of that
        # commit through renames and copies. In src/ and test/, a file whose name that commit also holds does too.
        $upstreamCommit = '040afc101f319145aef7279047d89ab12e590e58'

        $problems = @(
            Get-MissingPackageProblem
            $license = (Get-CommitFile -Path 'LICENSE').Trim()
            foreach ($package in Get-BuiltPackage) {
                $id = Get-PackageDetail -Package $package -Name 'id'
                $packed = $package.Files['LICENSE']
                $packedText = $packed ? [Text.Encoding]::UTF8.GetString($packed).TrimStart([char]0xFEFF).Replace("`r`n", "`n").Trim() : ''
                if (-not $license -or $packedText -cne $license) { "$id does not hold the text of LICENSE." }

                $copyright = Get-PackageDetail -Package $package -Name 'copyright'
                $notices = $package.Files.Keys -match '(^|/)NOTICE[^/]*$' | ForEach-Object { [Text.Encoding]::UTF8.GetString($package.Files[$_]) }
                if ($copyright -cnotmatch 'ValhallaTech') { "The copyright of $id does not name ValhallaTech." }
                if ("$copyright $notices" -cnotmatch 'Copyright 2022 \(c\) Scott Brady') { "$id does not keep the upstream copyright." }
            }

            $upstreamFiles = @(& git -C $root ls-tree -r --name-only $upstreamCommit | Where-Object { $_ -match '\.cs$' } | Split-Path -Leaf)
            $moved = @()
            if ($upstreamFiles.Count -eq 0) { "This clone does not hold commit $upstreamCommit, so upstream files cannot be told apart." }
            else {
                # First each step of the history, oldest first, and then the whole way at once.
                $detect = '-c', 'core.quotepath=off'
                # A file that shares 30% of its text with an upstream file comes from it, as when a file was split.
                $find = '--find-renames=30%', '--find-copies=30%', '-l0', '--name-status'
                $steps = @(Invoke-Git -Argument ($detect + 'log', '--reverse', '--topo-order', '-m', '--format=' + $find + "$upstreamCommit..$Sha"))
                $steps += @(Invoke-Git -Argument ($detect + 'diff' + $find + $upstreamCommit, $Sha))
                $origins = [Collections.Generic.HashSet[string]]::new([string[]]@(Invoke-Git -Argument ($detect + 'ls-tree', '-r', '--name-only', $upstreamCommit)))
                $moved = foreach ($step in $steps -match '^[RC]\d+\t') {
                    $from, $to = ($step -split "`t")[1, 2]
                    if ($origins.Contains($from) -and $origins.Add($to)) { $to }
                }
            }
            foreach ($path in Get-CommitPath -Match '\.cs$' | Where-Object {
                    $_ -cin $moved -or ($_ -match '^(src|test)/' -and (Split-Path -Path $_ -Leaf) -in $upstreamFiles) }) {
                if ((Get-CommitFile -Path $path) -cnotmatch '(?m)^// Modified by ValhallaTech: this file was changed from the original\.$') {
                    "$path lacks the change notice."
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-54: a new project can install and use the packages' -Tag 'Published' {
        $isFeed = $PackageSource -eq $feed
        $missing = @(if ($isFeed) { Get-FeedProblem })
        ($missing -join ' ') | Should-BeEmptyString

        $folder = Join-Path -Path $tempRoot -ChildPath 'new-project'
        New-Item -ItemType Directory -Path $folder | Out-Null
        $source = $isFeed ? $feed : (Resolve-Path -LiteralPath $PackageSource).Path
        # The token stays in an environment variable, which the file only names.
        $login = $isFeed ? @"
  <packageSourceCredentials>
    <release>
      <add key="Username" value="$owner" />
      <add key="ClearTextPassword" value="%RELEASE_FEED_TOKEN%" />
    </release>
  </packageSourceCredentials>
"@ : ''
        Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'nuget.config') -Value @"
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="release" value="$source" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
    <packageSource key="release"><package pattern="ValhallaTech.*" /></packageSource>
  </packageSourceMapping>
$login
</configuration>
"@
        $references = $packageIds | ForEach-Object { "    <PackageReference Include=""$_"" Version=""[$releaseVersion]"" />" }
        Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'NewProject.csproj') -Value @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
$($references -join "`n")
  </ItemGroup>
</Project>
"@
        Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'Program.cs') -Value @'
using System;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel;

using SigningKey signingKey = SigningKey.Generate(SigningAlgorithms.ES384);
var creator = new TokenCreator(new TokenCreatorOptions { Issuer = "https://issuer.test", SigningKey = signingKey });
string token = await creator.CreateSignedAsync(new TokenDescription { Audience = "https://api.test", Subject = "user-1" });

var options = new TokenValidatorOptions { Issuer = "https://issuer.test", Audience = "https://api.test" };
options.IssuerKeys.Add(new JsonWebKey(await signingKey.ExportPublicJwkAsync()));
TokenCheckResult result = await new TokenValidator(options).CheckAsync(token);

Console.WriteLine(result.Identity?.FindFirst("sub")?.Value ?? $"refused: {result.Error}");
'@
        try {
            if ($isFeed) { $env:RELEASE_FEED_TOKEN = & gh auth token }
            # Its own package folder, so that a copy from an earlier local build is never used.
            $env:NUGET_PACKAGES = Join-Path -Path $folder -ChildPath 'packages'
            $restore = Invoke-Tool -Command 'dotnet' -Argument 'restore' -Folder $folder
            $restore.ExitCode | Should-Be 0 -Because "the restore ended with: $(Get-LastLine -Text $restore.Output)"
            $build = Invoke-Tool -Command 'dotnet' -Argument 'build', '-c', 'Release', '--no-restore' -Folder $folder
            $build.ExitCode | Should-Be 0 -Because "the build ended with: $(Get-LastLine -Text $build.Output)"
            $run = Invoke-Tool -Command 'dotnet' -Argument 'run', '-c', 'Release', '--no-build' -Folder $folder
            $run.ExitCode | Should-Be 0 -Because "the program ended with: $(Get-LastLine -Text $run.Output)"
        }
        finally {
            Remove-Item -Path 'Env:RELEASE_FEED_TOKEN', 'Env:NUGET_PACKAGES' -ErrorAction SilentlyContinue
        }

        $run.Output.Trim() | Should-BeString 'user-1' -CaseSensitive
        $assets = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'obj/project.assets.json') -Raw | ConvertFrom-Json -AsHashtable
        $installed = $assets['targets']['net11.0']
        $found = foreach ($key in $installed.Keys -like 'ValhallaTech.*' | Sort-Object -Property { ($_ -split '/')[0] }) {
            $outside = @(foreach ($group in 'compile', 'runtime') { $installed[$key][$group]?.Keys -notlike 'lib/net11.0/*' })
            $hasAssets = $installed[$key].Contains('compile') -and $installed[$key].Contains('runtime')
            $hasAssets -and $outside.Count -eq 0 ? $key : "$key with assets outside lib/net11.0"
        }
        ($found -join ', ') | Should-BeString (($packageIds | ForEach-Object { "$_/$releaseVersion" }) -join ', ') -CaseSensitive
    }

    It 'AC-55: the records needed before publishing are complete' -Tag 'Gate' {
        $problems = @(Get-GateProblem)

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-55: 1.0.0 was published only after every gate and the approval' -Tag 'Published' {
        $problems = @(
            Get-GateProblem
            Get-FeedProblem

            $runPath = "repos/$repository/actions/workflows/release.yml/runs?head_sha=$Sha"
            $publish = Get-GitHubList -Path $runPath -Property 'workflow_runs' | ForEach-Object { Get-RunJob -RunId $_.id } |
                Where-Object { $_.name -ceq 'publish' -and $_.conclusion -eq 'success' } |
                Sort-Object -Property started_at | Select-Object -First 1
            if (-not $publish) { "No run of release.yml published commit $Sha." }
            else {
                $approvals = Get-GitHubList -Path "repos/$repository/actions/runs/$($publish.run_id)/approvals"
                $yes = @($approvals | Where-Object {
                        $_.state -eq 'approved' -and $_.user.login -ceq $owner -and $_.environments.name -ccontains $publishEnvironment
                    })
                if ($yes.Count -eq 0) { "Release run $($publish.run_id) has no approval by $owner." }
            }

            # P: the moment the first package appeared on the feed.
            $firstPublished = $packageIds | ForEach-Object { (Get-FeedVersion -PackageId $_).Version } | Where-Object { $_ } |
                ForEach-Object { $_.created_at } | Sort-Object | Select-Object -First 1
            if ($publish -and $firstPublished) {
                # A repeated job starts after the packages that an earlier attempt pushed, so the earliest attempt counts.
                # An attempt without a runner never started, so it cannot have pushed anything.
                $attempts = @(Get-RunJob -RunId $publish.run_id -Filter 'all' | Where-Object { $_.name -ceq 'publish' -and $_.runner_id })
                $firstStart = @($publish) + $attempts | ForEach-Object { $_.started_at } | Sort-Object | Select-Object -First 1
                if ($firstPublished -lt $firstStart) { 'The first package is older than the publish job.' }
            }

            $records = [ordered]@{}
            $ciRun = Get-CiRun
            if ($ciRun) {
                foreach ($job in Get-RunJob -RunId $ciRun.id | Where-Object { $_.name -cin 'test-windows', 'test-linux' }) {
                    $records["CI job $($job.name)"] = $job.completed_at
                }
            }
            $approval = Get-SecurityApproval
            if ($approval) { $records["Status $approvalContext"] = $approval.created_at }
            foreach ($name in $records.Keys) {
                # A record without a time has not ended, so it is not before anything.
                $time = $records[$name]
                if ($firstPublished -and -not ($time -and $time -lt $firstPublished)) { "$name came after the first package." }
                if ($publish -and -not ($time -and $time -lt $publish.started_at)) { "$name came after the publish job started." }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-56: every project and package targets .NET 11 and C# 15' -Tag 'Repo' {
        $problems = @(
            $projects = @(Get-CommitPath -Match '\.csproj$')
            if ($projects.Count -eq 0) { 'The commit has no project.' }
            foreach ($project in $projects) {
                $names = 'TargetFramework', 'TargetFrameworks', 'LangVersion'
                $arguments = @('msbuild', $project) + ($names | ForEach-Object { "-getProperty:$_" })
                $evaluation = Invoke-Tool -Command 'dotnet' -Argument $arguments -Folder (Get-CommitCopy)
                if ($evaluation.ExitCode -ne 0) {
                    "$project cannot be evaluated: $(Get-LastLine -Text $evaluation.Output)"
                    continue
                }
                $values = ($evaluation.Output | ConvertFrom-Json).Properties
                $frameworks = @("$($values.TargetFramework);$($values.TargetFrameworks)" -split ';' | Where-Object { $_ } | Sort-Object -Unique)
                if (($frameworks -join ', ') -cne 'net11.0') { "$project targets '$($frameworks -join ', ')'." }
                if ($values.LangVersion -notin '15', '15.0') { "$project uses C# '$($values.LangVersion)'." }
            }

            Get-MissingPackageProblem
            foreach ($package in Get-BuiltPackage) {
                $id = Get-PackageDetail -Package $package -Name 'id'
                $folders = @($package.Files.Keys -match '^lib/' | ForEach-Object { ($_ -split '/')[1] } | Sort-Object -Unique)
                if (($folders -join ', ') -cne 'net11.0') { "The lib folders of $id are '$($folders -join ', ')'." }
                $dependencies = $package.Metadata.GetElementsByTagName('dependency') | ForEach-Object { $_.GetAttribute('id') }
                if (-not ($dependencies -like 'Microsoft.IdentityModel.*')) { "$id does not depend on Microsoft.IdentityModel." }
            }

            foreach ($system in $systems) {
                $folder = Join-Path -Path $root -ChildPath "TestResults/test-$system"
                $file = (Test-Path -LiteralPath $folder) ?
                    (Get-ChildItem -LiteralPath $folder -Recurse -File -Filter 'platform.json' | Select-Object -First 1) :
                    $null
                if (-not $file) {
                    "There is no platform.json in TestResults/test-$system."
                    continue
                }
                $runtime = [version](Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json).runtimeVersion
                if ($runtime -lt [version]'11.0.1' -or $runtime -ge [version]'11.1') { "The $system tests ran on .NET $runtime." }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-56: each readme states .NET 11.0.1 as the minimum' -Tag 'Gate' {
        $problems = foreach ($path in @('README.md') + ($packageIds | ForEach-Object { "src/$_/README.md" })) {
            $text = Get-CommitFile -Path $path
            if (-not $text) { "There is no $path." }
            elseif (-not ($text -split "`n" -match '\.NET 11\.0\.1' -match 'minimum|or later|at least')) {
                "$path does not state .NET 11.0.1 as the minimum."
            }
        }

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-57: the whole suite passed on Windows and on Linux' -Tag 'Gate' {
        # T-1 to T-16 are the protections. AC-28 is the exchange with panva/jose, and AC-31 to AC-33 use OpenBao.
        $needed = @(1..16 | ForEach-Object { "T-$_" }) + @('AC-28', 'AC-31', 'AC-32', 'AC-33')

        $problems = @(
            foreach ($system in $systems) {
                $result = Get-CiResult -System $system
                $result.Problem
                foreach ($name in $result.NotPassed) { "On $system this test did not pass: $name." }
                if ($result.Passed.Count -eq 0) {
                    "On $system no test passed."
                    continue
                }

                $absent = @($needed | Where-Object { -not (Select-TestWithId -Name $result.Passed -Id $_) })
                if ($absent.Count -gt 0) { "On $system no passed test names $($absent -join ', ')." }

                # Both CI systems support both sizes. Results do not show whether AC-3 used the seam, so a system that
                # stops supporting one fails here and gets looked at.
                foreach ($size in 'supportsMLDsa65', 'supportsMLDsa87') {
                    $state = $result.Platform ? $result.Platform.PSObject.Properties[$size] : $null
                    if (-not $state -or $state.Value -isnot [bool]) { "platform.json of $system does not state $size." }
                    elseif (-not $state.Value) { "platform.json of $system says that $size is false." }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-58: the removed parts are gone' -Tag 'Repo' {
        $removedNames = 'EdDsa|Ed25519|Ed448|Base16|Base62|ByteArrayExtensions|StreamExtensions'
        $removedPackage = 'Duende.AspNetCore.Authentication.JwtBearer'
        $searchedWord = 'jquery'
        $privateFile = 'specs/identitymodel-supa-requirements.md'
        $ownPath = 'build/tests/Release.Tests.ps1'

        $problems = @(
            Get-MissingPackageProblem
            foreach ($package in Get-BuiltPackage) {
                $names = @($package.Api | ForEach-Object { $_.Member } | Where-Object { $_ -match $removedNames } | Sort-Object -Unique)
                if ($names.Count -gt 0) { "$($package.FileName) still has $($names -join ', ')." }
            }

            foreach ($path in Get-CommitPath -Match '^samples/|^specs/net10-four-pillar-hardening\.md$') { "$path is still there." }

            $found = @(Get-CommitPath -Match $searchedWord | Where-Object { $_ -notlike 'specs/*' -and $_ -ne $ownPath })
            # git grep ends with 1 when it finds nothing.
            $search = 'grep', '--ignore-case', '--files-with-matches', $searchedWord, $Sha, '--', '.', ':(exclude)specs', ":(exclude)$ownPath"
            $found += @(Invoke-Git -Argument $search -GoodExitCode 0, 1)
            foreach ($path in $found | Sort-Object -Unique) { "$path holds the word $searchedWord." }

            if ((& git -C $root rev-parse --is-shallow-repository) -ne 'false') { 'This clone does not hold the whole history.' }
            $commits = @(Invoke-Git -Argument 'log', '--all', '--oneline', '--', $privateFile)
            if ($commits.Count -gt 0) { "$($commits.Count) commits touch the private requirements file." }

            $restore = Invoke-Tool -Command 'dotnet' -Argument 'restore' -Folder (Get-CommitCopy)
            if ($restore.ExitCode -ne 0) { "The restore failed: $(Get-LastLine -Text $restore.Output)" }
            foreach ($project in Get-CommitPath -Match '\.csproj$') {
                $assets = Join-Path -Path (Get-CommitCopy) -ChildPath (Split-Path -Path $project) -AdditionalChildPath 'obj/project.assets.json'
                if (-not (Test-Path -LiteralPath $assets)) {
                    "$project has no restored packages."
                    continue
                }
                $libraries = (Get-Content -LiteralPath $assets -Raw | ConvertFrom-Json -AsHashtable)['libraries']
                if ($libraries.Keys -like "$removedPackage/*") { "$project references $removedPackage." }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-59: the support statement is complete and backed by passed tests' -Tag 'Gate' {
        # The statement has one table with the columns Algorithm, Operation, System, Supported (yes or no) and Tests.
        # Tests holds the full names of the tests as the result files show them, each between backticks.
        $algorithms = 'ES384', 'ES512', 'ML-DSA-65', 'ML-DSA-87', 'RS256', 'PS256', 'ECDH-ES+A256KW', 'A256GCM'
        $operations = 'sign', 'check', 'encrypt', 'decrypt'
        # What the library does with each algorithm, on both systems. Every other entry says no.
        $signs = 'ES384', 'ES512', 'ML-DSA-65', 'ML-DSA-87'
        $encrypts = 'ECDH-ES+A256KW', 'A256GCM'
        $supported = @{ sign = $signs; check = $signs + 'RS256', 'PS256'; encrypt = $encrypts; decrypt = $encrypts }

        $problems = @(
            $entries = @{}
            $statement = Get-CommitFile -Path 'docs/algorithm-support.md'
            if (-not $statement) { 'There is no docs/algorithm-support.md.' }
            else {
                # Every line with a | is a line of the table: first the header, then the separator, then the entries.
                $header, $separator, $rows = $statement -split "`n" -match '(?<!\\)\|' | ForEach-Object { $_.Trim() -replace '^\||(?<!\\)\|$' }
                if ("$header" -notmatch '^\s*Algorithm\s*\|\s*Operation\s*\|\s*System\s*\|\s*Supported\s*\|\s*Tests\s*$') { 'The first line of the table is not its header.' }
                if ("$separator" -notmatch '^\s*:?-+:?\s*(\|\s*:?-+:?\s*){4}$') { 'The second line of the table is not its separator.' }
            }
            foreach ($line in $statement ? $rows : @()) {
                $cells = @($line -split '(?<!\\)\|' | ForEach-Object { $_.Trim() })
                $isEntry = $cells.Count -eq 5 -and $cells[0].Trim('`') -in $algorithms -and $cells[1] -in $operations -and
                    $cells[2] -in $systems -and $cells[3] -in 'yes', 'no' -and $cells[4] -match '^`[^`]+`((\s|,|<br ?/?>)*`[^`]+`)*$'
                if (-not $isEntry) {
                    "The statement has a line that is no entry: '$line'."
                    continue
                }

                $key = "$($cells[0].Trim('`')) $($cells[1]) on $($cells[2])".ToLowerInvariant()
                if ($entries.Contains($key)) { "The statement has two entries for $key." }
                $entries[$key] = [pscustomobject]@{
                    Supported = $cells[3].ToLowerInvariant()
                    Tests     = @([regex]::Matches($cells[4], '`([^`]+)`') | ForEach-Object { $_.Groups[1].Value.Replace('\|', '|') })
                }
            }

            foreach ($system in $systems) {
                $result = Get-CiResult -System $system
                $result.Problem
                if (-not $statement) { continue }

                foreach ($algorithm in $algorithms) {
                    foreach ($operation in $operations) {
                        $key = "$algorithm $operation on $system".ToLowerInvariant()
                        $entry = $entries[$key]
                        if (-not $entry) {
                            "The statement has no entry for $key."
                            continue
                        }
                        $answer = $algorithm -in $supported[$operation] ? 'yes' : 'no'
                        if ($entry.Supported -ne $answer) { "The entry for $key must say $answer." }
                        foreach ($name in $entry.Tests | Where-Object { $_ -cnotin $result.Passed }) {
                            "The entry for $key names a test that did not pass there: $name."
                        }
                    }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-62: the changelog lists every breaking change' -Tag 'Gate' {
        $topics = [ordered]@{
            'New package IDs and namespaces' = 'ValhallaTech.Security.IdentityModel', 'namespaces'
            '.NET 11 only'                   = , '.NET 11 only'
            'EdDSA removed'                  = 'EdDSA', 'ExtendedJsonWebKeyConverter', 'ExtendedCryptoProvider'
            'Helpers removed'                = 'Base16', 'Base62', 'byte array', 'stream'
            'House algorithms'               = , 'only the house algorithms'
            'Public keys'                    = , 'public material only'
            'Password settings'              = 'invalid password settings', '0'
            'Password messages'              = , 'password messages'
            'Passwords of spaces'            = , 'made only of spaces'
            'Null arguments'                 = , 'ArgumentNullException'
        }

        $problems = @(
            $changelog = Get-CommitFile -Path 'CHANGELOG.md'
            $entry = [regex]::Match($changelog, '(?ms)^## (?<heading>[^\n]*(?<![\d.])1\.0\.0(?![\d.])[^\n]*)\n(?<body>.*?)(?=^## |\z)')
            if (-not $changelog) { 'There is no CHANGELOG.md.' }
            elseif (-not $entry.Success) { 'CHANGELOG.md has no 1.0.0 heading.' }
            else {
                if ($entry.Groups['heading'].Value -notmatch '\b\d{4}-\d{2}-\d{2}\b') { 'The 1.0.0 heading has no ISO date.' }
                # One line, so that a phrase is found across a line break.
                $body = $entry.Groups['body'].Value -replace '\s+', ' '
                foreach ($topic in $topics.Keys) {
                    # The number 0 has to stand alone, and not inside a version or a larger number.
                    $absent = @($topics[$topic] | Where-Object {
                            $_ -eq '0' ? ($body -notmatch '(?<![\w.])0(?!\.?\w)') : -not $body.Contains($_, [StringComparison]::OrdinalIgnoreCase)
                        })
                    if ($absent.Count -gt 0) { "The topic '$topic' lacks: $($absent -join ', ')." }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-63: a clean build means that analysis found nothing' -Tag 'Repo' {
        # What each project has to end up with. The two warnings are the ones that the .NET SDK itself leaves out.
        $needed = [ordered]@{
            AnalysisLevel             = '11\.0'
            AnalysisMode              = 'Recommended|All'
            AnalysisModeSecurity      = 'All'
            EnableNETAnalyzers        = 'true'
            RunAnalyzers              = '(true)?'
            RunAnalyzersDuringBuild   = '(true)?'
            CodeAnalysisRuleSet       = ''
            NoWarn                    = '1701;1702'
            EnforceCodeStyleInBuild   = 'true'
            GenerateDocumentationFile = 'true'
            TreatWarningsAsErrors     = 'true'
        }

        $problems = @(
            Get-BuildSettingProblem

            $arguments = 'build', '-c', 'Release', '--no-incremental', '-tl:off'
            $release = Invoke-Tool -Command 'dotnet' -Argument $arguments -Folder (Get-CommitCopy)
            if ($release.ExitCode -ne 0 -or $release.Output -cnotmatch '(?m)^\s*0 Warning\(s\)' -or $release.Output -cnotmatch '(?m)^\s*0 Error\(s\)') {
                "The release build is not clean (exit code $($release.ExitCode)): $(Get-LastLine -Text $release.Output)"
            }

            $packed = [ordered]@{}
            foreach ($project in Get-CommitPath -Match '\.\w*proj$') {
                $values = Get-ProjectProperty -Project $project -Name (@('IsPackable', 'PackageId') + $needed.Keys)
                foreach ($name in $needed.Keys) {
                    if ($values.$name -notmatch "^($($needed[$name]))$") { "$project ends up with $name '$($values.$name)', which is not approved." }
                }
                if ($values.IsPackable -ne 'false') { $packed[$project] = $values.PackageId }
            }
            foreach ($id in $packageIds | Where-Object { $_ -cnotin $packed.Values }) { "No project makes the package $id." }

            # One project at a time, because a project is not built when one that it needs has an error.
            foreach ($project in $packed.Keys) {
                $added = Join-Path -Path (Get-CommitCopy) -ChildPath (Split-Path -Path $project) -AdditionalChildPath 'AddedByTheCheck.cs'
                Set-Content -LiteralPath $added -Value @'
namespace ValhallaTech.Security.IdentityModel;

/// <summary>Added to a copy of the release, to show that analysis reports it.</summary>
public static class AddedByTheCheck
{
    public static void Run()
    {
        _ = System.Security.Cryptography.MD5.Create();
    }
}
'@
                $changedArguments = @('build', $project) + ($arguments | Select-Object -Skip 1)
                try { $changed = Invoke-Tool -Command 'dotnet' -Argument $changedArguments -Folder (Get-CommitCopy) }
                finally { Remove-Item -LiteralPath $added }
                foreach ($rule in 'CA5351', 'CS1591') {
                    $report = "AddedByTheCheck\.cs\([^\n]*\b$rule\b[^\n]*[\\/]$([regex]::Escape((Split-Path -Path $project -Leaf)))\b"
                    if ($changed.Output -cnotmatch $report) { "The build of $project with the added class does not report $rule." }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-64: the dependencies are safe and current and open source' -Tag 'Gate' {
        # Licenses on the OSI list that packages like these use. Another license fails, and then a person looks at it.
        $osiLicenses = 'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'ISC', 'MPL-2.0', 'PostgreSQL'

        $problems = @(
            $audit = Invoke-Tool -Command 'dotnet' -Folder (Get-CommitCopy) -Argument @(
                'list', (Get-CommitPath -Match '^[^/]+\.slnx$'), 'package', '--vulnerable', '--include-transitive', '--format', 'json')
            if ($audit.ExitCode -ne 0 -or $audit.Output -notmatch '"projects"' -or $audit.Output -match '"level"\s*:\s*"error"') {
                "The NuGet audit through https://api.nuget.org/v3/index.json failed: $(Get-LastLine -Text $audit.Output)"
            }
            $advisories = [regex]::Matches($audit.Output, '"severity"\s*:\s*"(High|Critical)"', 'IgnoreCase').Count
            if ($advisories -gt 0) { "NuGet reports $advisories High or Critical advisories." }

            foreach ($project in Get-CommitPath -Match '(^|/)package\.json$') {
                $path = $project -replace 'package\.json$', 'package-lock.json'
                if (@(Get-CommitPath) -cnotcontains $path) {
                    "$project has no package-lock.json."
                    continue
                }
                $folder = Join-Path -Path (Get-CommitCopy) -ChildPath (Split-Path -Path $path)
                $npmAudit = Invoke-Tool -Command 'npm' -Argument 'audit', '--json', '--package-lock-only' -Folder $folder
                $counts = [regex]::Match($npmAudit.Output, '"vulnerabilities"\s*:\s*\{[^{}]*"high"\s*:\s*(\d+)[^{}]*"critical"\s*:\s*(\d+)')
                if (-not $counts.Success) { "The npm audit of $path through https://registry.npmjs.org failed: $(Get-LastLine -Text $npmAudit.Output)" }
                elseif ($counts.Groups[1].Value -ne '0' -or $counts.Groups[2].Value -ne '0') { "npm reports High or Critical advisories for $path." }
            }

            $dependencies = @(Get-DirectDependency)
            foreach ($kind in 'NuGet', 'npm', 'action') {
                if ($kind -notin @($dependencies | ForEach-Object { $_.Kind })) { "No $kind dependency was found, so none was checked." }
            }
            foreach ($dependency in $dependencies) {
                $label = "$($dependency.Kind) $($dependency.Name) $($dependency.Version)"
                if (-not $dependency.Version) {
                    "$label has no pinned version."
                    continue
                }
                try { $state = Get-RegistryState -Dependency $dependency }
                catch {
                    $_.Exception.Message
                    continue
                }

                if ($dependency.Version -ne $state.Latest) { "$label is not the latest stable version, $($state.Latest)." }
                if ($dependency.Kind -eq 'action') {
                    if ($dependency.Version -eq $state.Latest -and $dependency.Pin -ne $state.Pin) { "$label is pinned to another commit." }
                    continue
                }
                if ($state.IsDeprecated) { "$label is deprecated." }
                # The NuGet audit above covers the packages of the projects, and not the tools.
                if ($dependency.Kind -eq 'NuGet tool' -and $state.HasAdvisory) { "$label has a High or Critical advisory." }
                if ($state.License -cnotin $osiLicenses) { "$label has the license '$($state.License)', which is not on the list." }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-65: the update tool covers every direct dependency' -Tag 'Gate' {
        $problems = @(
            $opened = @(Get-GitHubList -Path "repos/$repository/issues?state=all&creator=renovate%5Bbot%5D")
            if ($opened.Count -eq 0) { 'Renovate has opened no issue or pull request yet.' }

            # A dependency that the settings leave out is not covered, so only settings that leave out nothing are approved.
            if (-not (Get-CommitFile -Path 'renovate.json')) { 'There is no renovate.json, so what Renovate leaves out is unknown.' }
            else { Get-RenovateProblem }

            $dependencies = @(Get-DirectDependency)
            if ($dependencies.Count -eq 0) { 'No direct dependency was found, so none was checked.' }

            $dashboard = $opened | Where-Object { $_.state -eq 'open' -and $_.title -eq 'Dependency Dashboard' } | Select-Object -First 1
            if (-not $dashboard) { 'There is no open Dependency Dashboard issue, so what Renovate covers is unknown.' }
            else {
                $covered = $dashboard.body
                foreach ($dependency in $dependencies) {
                    # The dashboard lists each one between backticks, with its version after the name.
                    if ($covered -notmatch "``$([regex]::Escape($dependency.Name))[ @``]") {
                        "Renovate does not cover $($dependency.Kind) $($dependency.Name)."
                    }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    # A guard: it passes since the owner turned the setting on, before any of this was built.
    It 'AC-65: advisory alerts are on' -Tag 'Gate', 'Local' {
        $answer = Get-GitHub -Path "repos/$repository/vulnerability-alerts"

        $answer.Status | Should-Be 204 -Because 'GitHub answers 204 when advisory alerts are on and the login may see it'
    }

    It 'AC-66: the security policy names only the private channel' -Tag 'Gate' {
        $problems = @(
            # GitHub shows a policy in .github before the one in the root folder, so there must be none.
            $other = Get-GitHub -Path "repos/$repository/contents/.github/SECURITY.md"
            if ($other.Status -ne 404) { "The default branch must not hold .github/SECURITY.md (GitHub answered $($other.Status))." }
            $answer = Get-GitHub -Path "repos/$repository/contents/SECURITY.md"
            if ($answer.Status -ne 200) { "SECURITY.md on the default branch cannot be read (GitHub answered $($answer.Status))." }
            else {
                $policy = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($answer.Body.content))
                if (-not $policy.Contains("$repositoryUrl/security/advisories/new")) { 'SECURITY.md does not link to the private channel.' }
                if ($policy -match '[\w.+-]+@[\w-]+\.\w+') { 'SECURITY.md holds an email address.' }
                if ($policy -match 'scottbrady') { 'SECURITY.md names upstream.' }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    # A guard: it passes since the owner turned the setting on, before any of this was built.
    It 'AC-66: private vulnerability reporting is on' -Tag 'Gate', 'Local' {
        $answer = Get-GitHub -Path "repos/$repository/private-vulnerability-reporting"

        $isOn = $answer.Status -eq 200 -and $answer.Body.enabled -eq $true
        $isOn | Should-Be $true -Because "GitHub must say that it is enabled, and it answered $($answer.Status)"
    }

    It 'AC-67: the tests of every chain came before its code' -Tag 'Gate', 'Local' {
        # The report holds chains, one object for each chain, with the properties chain and tests. Each test has:
        # - name: as the test runner shows it
        # - kind: acceptance or unit
        # - class: the name of its class, without the namespace, for a unit test
        # - whenAdded: failed-assertion, failed-otherwise, not-compiled or passed, at the commit that added the test
        # - atRelease: passed or anything else, at the commit under test
        #
        # The specification gives each chain in sections 3.4 and 3.7: the item that adds its tests, its criteria and its
        # unit tests. A guard may pass when it is added. WholeGuard is a criterion with nothing but guards, and of any
        # other criterion at least one test has to fail first.
        $specified = [ordered]@{
            A = @{
                Item = 'WI-6'; Criterion = @(1..17) + @(26..30) + 61; Guard = 14, 17, 61; WholeGuard = 17
                Unit = 'TokenFormCheckTests', 'JwkReaderTests', 'LifetimeRuleTests', 'ChallengeWriterTests'
            }
            B = @{
                Item = 'WI-10'; Criterion = @(4, 13) + @(18..28); Guard = @(); WholeGuard = @()
                Unit = 'P384PointTests', 'ConcatKdfTests', 'EncryptedTokenReaderTests'
            }
            C = @{ Item = 'WI-12'; Criterion = 34..37; Guard = 37; WholeGuard = 37; Unit = 'IssuerKeyScheduleTests' }
            D = @{ Item = 'WI-15'; Criterion = 26, 27, 31, 32, 33; Guard = @(); WholeGuard = @(); Unit = 'OpenBaoAnswerTests' }
            E = @{
                Item = 'WI-18'; Criterion = @(8) + @(38..46); Guard = 38; WholeGuard = 38
                Unit = 'DPoPProofStepTests', 'ProofAgeTests', 'SingleCopyProofRecordTests'
            }
            F = @{ Item = 'WI-21'; Criterion = 48..51; Guard = 49, 50; WholeGuard = @(); Unit = 'PasswordRuleSetTests' }
            G = @{ Item = 'WI-24'; Criterion = 47, 54, 55, 57, 65, 66, 67; Guard = 65, 66; WholeGuard = @(); Unit = @() }
        }
        $reportPath = Join-Path -Path $tempRoot -ChildPath 'test-first.json'
        $script = Join-Path -Path $root -ChildPath 'build/Test-TestFirst.ps1'

        $problems = @(
            Get-WorkTreeProblem
            $check = Invoke-Tool -Command 'pwsh' -Argument '-NoProfile', '-NonInteractive', '-File', $script, '-ReportPath', $reportPath
            if ($check.ExitCode -ne 0) { "Test-TestFirst.ps1 exited with $($check.ExitCode)." }
            if (-not (Test-Path -LiteralPath $reportPath)) { 'Test-TestFirst.ps1 wrote no report.' }
            else {
                $reported = @((Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json).chains)
                $planned = @((Get-Content -LiteralPath (Join-Path -Path $root -ChildPath 'build/test-first.json') -Raw | ConvertFrom-Json).chains)
                $letters = $specified.Keys -join ', '
                foreach ($list in @{ Name = 'build/test-first.json'; Chains = $planned }, @{ Name = 'The report'; Chains = $reported }) {
                    $held = @($list.Chains | ForEach-Object { $_.chain } | Sort-Object) -join ', '
                    if ($held -cne $letters) { "$($list.Name) holds the chains '$held' and not '$letters'." }
                }

                foreach ($letter in $specified.Keys) {
                    $chain = $planned | Where-Object { $_.chain -ceq $letter } | Select-Object -First 1
                    $entry = $reported | Where-Object { $_.chain -ceq $letter } | Select-Object -First 1
                    if (-not $chain -or -not $entry) { continue }

                    $want = $specified[$letter]
                    $criteria = @($want.Criterion | ForEach-Object { "AC-$_" })
                    $guards = @($want.Guard | ForEach-Object { "AC-$_" })
                    $comparisons = [ordered]@{
                        'tests commit' = "test($($want.Item)): Chain: $letter", "$($chain.testsCommit.subjectPrefix) $($chain.testsCommit.line)"
                        'criteria'     = (@($criteria | Sort-Object) -join ' '), (@($chain.acceptance | Sort-Object) -join ' ')
                        'unit tests'   = (@($want.Unit | Sort-Object) -join ' '), (@($chain.unitTestClasses | Sort-Object) -join ' ')
                    }
                    foreach ($part in $comparisons.Keys) {
                        $expected, $have = $comparisons[$part]
                        if ($have -cne $expected) { "The plan gives chain $letter the $part '$have' and not '$expected'." }
                    }
                    foreach ($guard in $chain.guards | Where-Object { $_.criterion -cnotin $guards }) {
                        "The plan gives chain $letter a guard for $($guard.criterion)."
                    }

                    $tests = @($entry.tests)
                    $acceptance = @($tests | Where-Object { $_.kind -eq 'acceptance' } | ForEach-Object { $_.name })
                    $failedFirst = @($tests | Where-Object { $_.kind -eq 'acceptance' -and $_.whenAdded -eq 'failed-assertion' } | ForEach-Object { $_.name })
                    foreach ($id in $criteria) {
                        $isWholeGuard = $id -cin @($want.WholeGuard | ForEach-Object { "AC-$_" })
                        if (-not (Select-TestWithId -Name $acceptance -Id $id)) { "Chain $letter has no test for $id." }
                        elseif (-not $isWholeGuard -and -not (Select-TestWithId -Name $failedFirst -Id $id)) { "Chain $letter has no test for $id that failed first." }
                    }
                    foreach ($class in $want.Unit) {
                        $first = @($tests | Where-Object { $_.kind -eq 'unit' -and $_.class -ceq $class -and $_.whenAdded -eq 'failed-assertion' })
                        if ($first.Count -eq 0) { "Chain $letter has no test in $class that failed first." }
                    }

                    foreach ($test in $tests) {
                        $isGuard = $test.whenAdded -eq 'passed' -and $test.kind -eq 'acceptance' -and @($chain.guards | Where-Object {
                                $_.criterion -cin $guards -and $_.name -and $test.name -clike $_.name -and
                                (Select-TestWithId -Name $test.name -Id $_.criterion)
                            }).Count -gt 0
                        if ($test.whenAdded -ne 'failed-assertion' -and -not $isGuard) {
                            "Chain ${letter}: '$($test.name)' was '$($test.whenAdded)' when it was added."
                        }
                        # Chain G is this file. Its results at the commit under test are those of this run and of the
                        # run after publishing, and this test cannot wait for either of them.
                        if ($letter -cne 'G' -and $test.atRelease -ne 'passed') {
                            "Chain ${letter}: '$($test.name)' is '$($test.atRelease)' at the commit."
                        }
                    }
                }
            }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }

    It 'AC-68: the tests cover at least 80% of each package' -Tag 'Repo' {
        $script = Join-Path -Path $root -ChildPath 'build/Test-Coverage.ps1'
        $madeUpReport = Join-Path -Path $root -ChildPath 'build/Test-Coverage.79-9.cobertura.xml'
        # -Command and not -File, because -File cannot pass a list.
        $results = $systems | ForEach-Object { "'$(Join-Path -Path $root -ChildPath "TestResults/test-$_")'" }

        $problems = @(
            Get-WorkTreeProblem
            $real = Invoke-Tool -Command 'pwsh' -Argument '-NoProfile', '-NonInteractive', '-Command', "& '$script' -Path $($results -join ', '); exit `$LASTEXITCODE"
            if ($real.ExitCode -ne 0) { "The coverage check failed: $(Get-LastLine -Text $real.Output)" }
            foreach ($id in $packageIds) {
                $figure = [regex]::Match($real.Output, "(?m)^PASS\s+$([regex]::Escape($id)) (?<percent>[\d.]+)%")
                if (-not $figure.Success -or [decimal]$figure.Groups['percent'].Value -lt 80) { "There is no coverage figure of 80% or more for $id." }
            }

            $madeUp = Invoke-Tool -Command 'pwsh' -Argument '-NoProfile', '-NonInteractive', '-File', $script, '-Path', $madeUpReport
            if ($madeUp.ExitCode -eq 0) { 'The coverage check passes the made-up report of 79.9%.' }
            if ($madeUp.Output -notmatch 'ValhallaTech\.Security\.IdentityModel[^\n]*\b79\.9\b') { 'The coverage check does not name the package at 79.9.' }
        )

        ($problems -join ' ') | Should-BeEmptyString
    }
}
