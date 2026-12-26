#Requires -Version 7.6

<#
.SYNOPSIS
Gives Save-JobArtifact, which downloads the artifact that one job of a workflow run uploaded.

.DESCRIPTION
Dot-source this file, then call the function. Save-ReleasePackage.ps1, Save-SpeedReport.ps1 and Save-TaggedPackage.ps1
use it, so all three take their files in the same way. It also gives Read-GitHubList, which reads every page of an
address of GitHub's API.

It needs gh, with a login that can read the workflow runs of the repository.

.EXAMPLE
. ./build/Save-JobArtifact.ps1
$job = @{ JobName = 'pack'; StepName = 'Upload the packages' }
Save-JobArtifact -Repository owner/name -RunId 1 -Name nuget-packages @job -Path artifacts/release
#>

function Read-GitHubList {
    <#
    .SYNOPSIS
    Reads every page of an address of GitHub's API, and gives the objects that the filter picks from each page.
    .PARAMETER Address
    The address, without the host.
    .PARAMETER Filter
    What to take from each page, as a jq filter.
    .EXAMPLE
    Read-GitHubList -Address 'repos/owner/name/actions/runs/1/artifacts' -Filter '.artifacts[]'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][string]$Filter
    )

    $lines = @(& gh api --method GET --paginate $Address --jq $Filter)
    if ($LASTEXITCODE -ne 0) { throw "GitHub cannot be read at $Address." }
    $lines | ConvertFrom-Json
}

function Save-GitHubFile {
    <#
    .SYNOPSIS
    Downloads a file from an address of GitHub's API byte for byte, and says whether GitHub has it.
    .PARAMETER Address
    The address, without the host.
    .PARAMETER Destination
    The file to write. When GitHub does not have the file, its content means nothing.
    .EXAMPLE
    Save-GitHubFile -Address 'repos/owner/name/actions/artifacts/1/zip' -Destination some.zip
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][string]$Destination
    )

    $token = & gh auth token
    if ($LASTEXITCODE -ne 0) { throw 'gh has no login for GitHub.' }
    $request = @{ Headers = @{ Authorization = "Bearer $token" }; TimeoutSec = 60; MaximumRetryCount = 2; RetryIntervalSec = 5 }
    $uri = "https://api.github.com/$Address"
    $status = [int](Invoke-WebRequest -Uri $uri -OutFile $Destination -PassThru -SkipHttpErrorCheck @request).StatusCode
    # GitHub answers 410 for a file that it no longer keeps.
    if ($status -notin 200, 404, 410) { throw "GitHub cannot be read at ${uri}: it answered $status." }
    $status -eq 200
}

function Save-JobArtifact {
    <#
    .SYNOPSIS
    Downloads the artifact that a step of a job uploaded, and unpacks it.
    .DESCRIPTION
    An artifact does not say which job it comes from. But the step that uploads it writes the ID and the SHA-256 of the
    artifact to the log of its job. So this takes the one artifact of the run with that name, looks for both in the log
    of the step, downloads the artifact by its ID, and compares the SHA-256 of the file.

    Every attempt of the run counts, because a job that was not repeated keeps the artifact of an earlier one. GitHub
    may list such a job again as a copy. The job itself is still listed, so a copy without a log changes nothing.

    Any failure is an error, and then nothing is unpacked.
    .PARAMETER Repository
    The repository, as owner/name.
    .PARAMETER RunId
    The ID of the workflow run.
    .PARAMETER Name
    The exact name of the artifact.
    .PARAMETER JobName
    The name of the job that uploaded it, as GitHub shows it.
    .PARAMETER StepName
    The name of the step that uploaded it.
    .PARAMETER Path
    The folder that gets the files of the artifact. It is created when it is not there.
    .EXAMPLE
    Save-JobArtifact -Repository owner/name -RunId 1 -Name results -JobName test -StepName 'Upload the results' -Path results
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][long]$RunId,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][string]$StepName,
        [Parameter(Mandatory)][string]$Path
    )

    $actions = "repos/$Repository/actions"
    $found = @(Read-GitHubList -Address "$actions/runs/$RunId/artifacts?per_page=100" -Filter '.artifacts[]' |
            Where-Object { $_.name -ceq $Name -and -not $_.expired })
    if ($found.Count -ne 1) { throw "Run $RunId has $($found.Count) artifacts $Name that can be downloaded, and not exactly one." }
    $artifact = $found[0]
    if ("$($artifact.PSObject.Properties['digest']?.Value)" -cnotmatch '\Asha256:([0-9a-f]{64})\z') {
        throw "GitHub gives no SHA-256 for the artifact $Name of run $RunId."
    }
    $hash = $Matches[1]

    $steps = @(foreach ($job in Read-GitHubList -Address "$actions/runs/$RunId/jobs?filter=all&per_page=100" -Filter '.jobs[]') {
            if ($job.name -cne $JobName -or -not $job.runner_id) { continue }
            $job.steps | Where-Object { $_.name -ceq $StepName -and $_.conclusion -ceq 'success' } |
                Select-Object -Property started_at, completed_at, @{ Name = 'JobId'; Expression = { $job.id } }
        })
    if ($steps.Count -eq 0) { throw "Run $RunId has no job $JobName in which the step '$StepName' succeeded." }

    $file = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "artifact-$([guid]::NewGuid().ToString('n'))"
    try {
        $isFromStep = $false
        foreach ($step in $steps) {
            if (-not (Save-GitHubFile -Address "$actions/jobs/$($step.JobId)/logs" -Destination "$file.log")) { continue }

            # The step and its log have the time of the same runner. The step has whole seconds, cut off and not rounded,
            # so the times are compared as text up to the second.
            $first, $last = $step.started_at, $step.completed_at | ForEach-Object { $_.ToString('s') }
            $log = @(Get-Content -LiteralPath "$file.log" | Where-Object {
                    $_ -match '\A(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d+Z ' -and $Matches[1] -ge $first -and $Matches[1] -le $last
                }) -join "`n"
            if ($log -match "(?<!\d)$($artifact.id)(?!\d)" -and $log.Contains($hash)) { $isFromStep = $true; break }
        }
        if (-not $isFromStep) {
            throw "The log of the step '$StepName' of the job $JobName does not give the ID $($artifact.id) and the SHA-256 of the artifact $Name of run $RunId."
        }

        if (-not (Save-GitHubFile -Address "$actions/artifacts/$($artifact.id)/zip" -Destination "$file.zip")) {
            throw "The artifact $Name of run $RunId cannot be downloaded."
        }
        if ((Get-FileHash -LiteralPath "$file.zip" -Algorithm SHA256).Hash -ne $hash) {
            throw "The download of the artifact $Name of run $RunId does not have the SHA-256 that GitHub gives."
        }
        Expand-Archive -LiteralPath "$file.zip" -DestinationPath $Path -ErrorAction Stop
    }
    finally { Remove-Item -LiteralPath "$file.log", "$file.zip" -Force -ErrorAction Ignore }
}
