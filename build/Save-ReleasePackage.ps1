#Requires -Version 7.6

<#
.SYNOPSIS
Downloads the packages that CI built and tested for a commit, and checks everything that could stop their release.

.DESCRIPTION
Takes the artifact nuget-packages of the CI run that the push of the commit to master started, as the job pack uploaded
it. A run of a pull request never counts, because it tests a merge and not the commit itself. The whole run must have
succeeded.

Then it checks four things:

- The packages belong together, as Test-ReleasePackage.ps1 says, and the repository does not have the tag yet.
- The feed does not have this version yet. When a job failed after it published one of the packages, it can run again:
  a package on the feed is fine when it is the same as the one of this release, as Compare-PublishedPackage.ps1 says,
  and when this workflow run published it.
- .github/workflows is the same at the commit and on master. GitHub needs that to create the GitHub release.
- The newest status release/security-review of the commit is a success that the owner set.

It publishes nothing and only reads from GitHub, so it can run at any time. release.yml runs it before anybody is asked
for approval, and again right before the first package is pushed.

Exits 0 when the packages are ready, and 1 when they are not or something cannot be read. It needs gh, with a login that
can read packages.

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
$approvalContext = 'release/security-review'

. (Join-Path -Path $PSScriptRoot -ChildPath 'Compare-PublishedPackage.ps1')
. (Join-Path -Path $PSScriptRoot -ChildPath 'Save-JobArtifact.ps1')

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

function Get-WorkflowHash {
    <#
    .SYNOPSIS
    Gives git's hash of the folder .github/workflows at a commit. It covers every file in the folder.
    .PARAMETER Commit
    The full hash of the commit.
    .EXAMPLE
    Get-WorkflowHash -Commit (git rev-parse HEAD)
    #>
    param([Parameter(Mandatory)][string]$Commit)

    $folder = Get-GitHubItem -Address "repos/$repository/contents/.github?ref=$Commit" | Where-Object { $_.name -ceq 'workflows' }
    if (-not $folder) { throw "Commit $Commit has no folder .github/workflows." }
    $folder.sha
}

function Get-PublishStart {
    <#
    .SYNOPSIS
    Gives the time when the job publish of this workflow run started for the first time, or nothing before that.
    .DESCRIPTION
    A job without a runner never started. Outside a workflow run there is no such job either.
    .EXAMPLE
    Get-PublishStart
    #>
    if (-not $env:GITHUB_RUN_ID) { return }
    (Get-GitHubItem -Address "repos/$repository/actions/runs/$env:GITHUB_RUN_ID/jobs?filter=all&per_page=100").jobs |
        Where-Object { $_.name -ceq 'publish' -and $_.runner_id } | ForEach-Object { $_.started_at } |
        Sort-Object | Select-Object -First 1
}

$runs = (Get-GitHubItem -Address "repos/$repository/actions/workflows/ci.yml/runs?head_sha=$Sha&event=push&branch=master&per_page=100").workflow_runs
$run = $runs | Sort-Object -Property run_started_at -Descending | Select-Object -First 1
if (-not $run) { throw "No push of $Sha to master started a CI run." }
if ($run.conclusion -cne 'success') { throw "CI run $($run.id) of $Sha has the conclusion '$($run.conclusion)'." }

if (Get-GitHubItem -Address "repos/$repository/git/ref/tags/$Version") { throw "The repository already has the tag $Version." }

if (Test-Path -Path (Join-Path -Path $Path -ChildPath '*.nupkg')) { throw "'$Path' already holds packages." }
$upload = @{ Name = 'nuget-packages'; JobName = 'pack'; StepName = 'Upload the packages' }
Save-JobArtifact -Repository $repository -RunId $run.id @upload -Path $Path

# Nothing is restored here, so this only checks that the SBOMs are there. The job pack of that run compared them byte for
# byte with what its restore gives, and the run succeeded.
& (Join-Path -Path $PSScriptRoot -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $Path -Sha $Sha -Version $Version -ComparedInCi
if ($LASTEXITCODE -ne 0) { exit 1 }

$alreadyThere = @(foreach ($package in Get-ChildItem -LiteralPath $Path -File -Filter '*.nupkg') {
        $id = $package.Name.Substring(0, $package.Name.Length - ".$Version.nupkg".Length)
        $published = Get-GitHubItem -Address "users/$owner/packages/nuget/$id/versions?per_page=100" |
            Where-Object { $_.name -eq $Version } | Select-Object -First 1
        if (-not $published) { continue }

        $result = Compare-PublishedPackage -Package $package -Version $Version
        if (-not $result.IsThere) { throw "GitHub lists $id $Version, but the feed does not give it. Run the failed job again later." }
        if (-not $result.IsSame) {
            throw "The feed already has $id $Version, and it is not the package of this release. The owner has to look at the feed."
        }

        # The checks after publishing need the packages and the approval to be of one run, so another run cannot finish
        # what an earlier one began. They compare the same two times.
        $start = Get-PublishStart
        if (-not $start -or $published.created_at -lt $start) {
            throw "The feed already has $id $Version from before this run published anything. Run the failed jobs of the run " +
            'that published it again, and start no new one: gh run rerun <run> --failed.'
        }
        "$id ($($result.Match))"
    })

# GitHub refuses a GitHub release on a commit whose workflow files differ from those on master, when the token is the
# workflow's own. Nothing can be published twice, so this is checked before the first package.
$master = (Get-GitHubItem -Address "repos/$repository/git/ref/heads/master").object.sha
if ((Get-WorkflowHash -Commit $Sha) -cne (Get-WorkflowHash -Commit $master)) {
    throw "The files in .github/workflows on master ($master) differ from those of $Sha, so the GitHub release could not be " +
    'created. Put those files on master back as they are in the release commit, and run the failed job again. When the ' +
    'feed has none of the packages yet, you can also release the newer commit.'
}

# Last, so that nothing but the push itself comes after it. The check of AC-55 reads the status in the same way.
$statuses = @(& gh api --method GET --paginate "repos/$repository/commits/$Sha/statuses?per_page=100" --jq '.[]')
if ($LASTEXITCODE -ne 0) { throw "The statuses of $Sha cannot be read." }
$approval = $statuses | ConvertFrom-Json | Where-Object { $_.context -ceq $approvalContext } |
    Sort-Object -Property created_at, id -Descending | Select-Object -First 1
if (-not $approval) { throw "Commit $Sha has no status $approvalContext." }
$setBy = $approval.creator?.login
if ($setBy -cne $owner) { throw "The newest status $approvalContext was set by '$setBy' and not by $owner." }
if ($approval.state -cne 'success') { throw "The newest status $approvalContext is '$($approval.state)'." }

$feedState = $alreadyThere.Count -eq 0 ? "does not have $Version yet" : "already has the same $($alreadyThere -join ' and ')"
Write-Output "PASS   The packages of CI run $($run.id) are ready, and the feed $feedState."
exit 0
