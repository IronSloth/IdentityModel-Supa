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
    # A stand-in for gh answers from Answers, by a part of the address, and the longest part that fits wins. An address
    # without an answer does not exist. Files holds what GitHub gives as a file: a path, or the status that it answers with
    # instead. A stand-in for the feed and for nuget.org gives the packages in the folder Published, or answers with
    # FeedStatus. Nothing here waits: a script that would sleep runs Later instead.
    BeforeAll {
        . (Join-Path -Path $build -ChildPath 'Compare-PublishedPackage.ps1')
        . (Join-Path -Path $build -ChildPath 'Save-JobArtifact.ps1')
        $script:sha = 'a' * 40
        $script:newer = 'c' * 40
        $script:names = 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore'
        $script:previous = @{}
        foreach ($name in 'gh', 'dotnet', 'Invoke-WebRequest', 'Start-Sleep') { $previous[$name] = Get-Item -Path "Function:global:$name" -ErrorAction Ignore }
        $script:previousRun = $env:GITHUB_RUN_ID

        $github = @{ Later = {}; FeedStatus = 200 }
        $script:github = $github
        Set-Item -Path 'Function:global:gh' -Value {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'auth') { return 'made-up' }
            $address = @($args -like 'repos/*') + @($args -like 'users/*') | Select-Object -First 1
            $key = $github.Answers.Keys | Where-Object { $address.Contains($_) } | Sort-Object -Property Length -Descending | Select-Object -First 1
            if ($key) { return $github.Answers[$key] }
            $global:LASTEXITCODE = 1
            'gh: Not Found (HTTP 404)'
        }.GetNewClosure()
        Set-Item -Path 'Function:global:Invoke-WebRequest' -Value {
            param([string]$Uri, [string]$OutFile)

            $address = $Uri
            if ($address -like 'https://api.github.com/*') {
                $file = $github.Files[($address -split '/actions/')[1]] ?? 404
                if ($file -is [int]) { return @{ StatusCode = $file } }
                Copy-Item -LiteralPath $file -Destination $OutFile
                return @{ StatusCode = 200 }
            }
            if ($address -like '*/index.json') {
                return @{ Content = '{"resources":[{"@id":"https://feed.test/download","@type":"PackageBaseAddress/3.0.0"}]}' }
            }
            if ($address -cne $address.ToLowerInvariant()) { throw "The feed does not know $address." }
            if ($address -like 'https://api.nuget.org/*' -and
                $address -cnotmatch '\Ahttps://api\.nuget\.org/v3-flatcontainer/([^/]+)/([^/]+)/\1\.\2\.nupkg\z') { return @{ StatusCode = 404 } }
            if ($github.FeedStatus -ne 200) { return @{ StatusCode = $github.FeedStatus } }
            $file = Join-Path -Path $github.Published -ChildPath ($address -split '/')[-1]
            if (-not (Test-Path -LiteralPath $file)) { return @{ StatusCode = 404 } }
            Copy-Item -LiteralPath $file -Destination $OutFile
            @{ StatusCode = 200 }
        }.GetNewClosure()
        Set-Item -Path 'Function:global:Start-Sleep' -Value { & $github.Later }.GetNewClosure()

        function Save-Archive {
            # Writes an archive with the given files, each as a path and its text or its bytes. A path can come twice.
            param([string]$Path, [object[]]$File, [datetime]$Time = '2027-01-01')

            $archive = [IO.Compression.ZipFile]::Open($Path, 'Create')
            foreach ($item in $File) {
                $entry = $archive.CreateEntry($item[0])
                $entry.LastWriteTime = $Time
                $bytes = $item[1] -is [string] ? [Text.Encoding]::UTF8.GetBytes($item[1]) : $item[1]
                $stream = $entry.Open()
                $stream.Write($bytes, 0, $bytes.Length)
                $stream.Dispose()
            }
            $archive.Dispose()
        }

        function Get-MadeUpUpload {
            # Gives what GitHub has after a step of a job uploaded an archive: the artifact, the job, and the log of the job.
            param([string]$Archive, [long]$Id, [string]$Name, [long]$JobId, [string]$JobName, [string]$StepName)

            $hash = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
            @{
                Archive  = $Archive
                Artifact = @{ id = $Id; name = $Name; digest = "sha256:$hash"; expired = $false }
                Job      = @{ id = $JobId; name = $JobName; runner_id = 5; steps = @(
                        @{ name = 'Test'; conclusion = 'success'; started_at = '2027-01-01T10:00:00Z'; completed_at = '2027-01-01T10:00:50Z' }
                        @{ name = $StepName; conclusion = 'success'; started_at = '2027-01-01T10:01:00Z'; completed_at = '2027-01-01T10:01:02Z' })
                }
                Log      = @(
                    '2027-01-01T10:00:00.1000000Z The tests passed.'
                    "2027-01-01T10:01:00.0000000Z SHA256 digest of uploaded artifact is $hash"
                    "2027-01-01T10:01:02.9000000Z Artifact $Name has been successfully uploaded! Final size is 3 bytes. Artifact ID is $Id")
            }
        }

        function Publish-MadeUpRun {
            # Makes the stand-ins answer for all jobs of a run and what they uploaded. Artifact can be nothing. Log and
            # Archive can also be the status that GitHub answers with instead of the file.
            param([long]$RunId, [hashtable[]]$Upload)

            $github.Files = @{}
            $github.Answers["runs/$RunId/artifacts"] = $Upload.Artifact | Where-Object { $_ } | ForEach-Object { $_ | ConvertTo-Json -Compress }
            $github.Answers["runs/$RunId/jobs?filter=all"] = $Upload.Job | ForEach-Object { $_ | ConvertTo-Json -Compress }
            foreach ($item in $Upload) {
                if ($item.Artifact) { $github.Files["artifacts/$($item.Artifact.id)/zip"] = $item.Archive }
                $log = $item.Log
                if ($log -isnot [int]) {
                    $log = Join-Path -Path $TestDrive -ChildPath "$([guid]::NewGuid().ToString('n')).log"
                    Set-Content -LiteralPath $log -Value $item.Log -Encoding utf8BOM
                }
                $github.Files["jobs/$($item.Job.id)/logs"] = $log
            }
        }

        # A stand-in for dotnet package list. Libraries holds the version of each package that it lists.
        $nuget = @{ Libraries = @{} }
        $script:nuget = $nuget
        Set-Item -Path 'Function:global:dotnet' -Value {
            $global:LASTEXITCODE = 0
            $direct, $indirect = foreach ($id in 'Some.Library', 'other.Library') { @{ id = $id; resolvedVersion = $nuget.Libraries[$id] } }
            $framework = @{ topLevelPackages = @($direct) }
            if ($args -contains '--include-transitive') { $framework.transitivePackages = @($indirect) }
            @{ projects = @(@{ frameworks = @($framework) }) } | ConvertTo-Json -Depth 6
        }.GetNewClosure()

        function Save-MadeUpPackage {
            # Writes a package with one assembly. The time is only in the archive, and not in a file of the package. Sbom is
            # a list of files, each as a path and its content, so that a package can also hold no SBOM or two.
            param([string]$Path, [string]$Id, [string]$Commit, [string]$Need, [string]$Code = 'code', [datetime]$Time = '2027-01-01',
                [object[]]$Sbom = @(, @('sbom.cdx.json', 'an SBOM')))

            $needed = $Id -like '*AspNetCore' ? @{ $names[0] = $Need } : @{ 'Some.Library' = '2.0.0'; 'other.Library' = '3.0.0' }
            $dependencies = $needed.Keys | ForEach-Object { "<dependency id=`"$_`" version=`"$($needed[$_])`" />" }
            $details = "<package><metadata><id>$Id</id><version>1.0.0</version><repository commit=`"$Commit`" />" +
            "<dependencies>$dependencies</dependencies></metadata></package>"
            $files = @("$Id.nuspec", $details), @("lib/net11.0/$Id.dll", $Code)
            Save-Archive -Path $Path -Time $Time -File ($files + $Sbom)
        }

        function Save-MadeUpProject {
            # Writes what a restore leaves of both projects: a project.assets.json for each, and the files of two libraries.
            # The AspNetCore project needs the core one, and that needs both libraries.
            param([string]$Path)

            $nuget.Libraries = @{ 'Some.Library' = '2.0.0'; 'other.Library' = '3.0.0' }
            $target = @{ 'Some.Library/2.0.0' = @{ type = 'package'; dependencies = @{ 'other.Library' = '3.0.0' } }; 'other.Library/3.0.0' = @{ type = 'package' } }
            $libraries = @{ "$($names[0])/1.0.0" = @{ type = 'project'; path = '../made-up/place.csproj' } }
            foreach ($key in @($target.Keys)) {
                $file = "$($key.ToLowerInvariant().Replace('/', '.')).nupkg"
                New-Item -ItemType File -Path "$Path/nuget/$($key.ToLowerInvariant())/$file" -Value 'abc' -Force | Out-Null
                $libraries[$key] = @{ type = 'package'; path = $key.ToLowerInvariant(); sha512 = 'bm90IG9mIHRoZSBmaWxl'; files = @('lib/a.dll', "$file.sha512") }
            }

            foreach ($id in $names) {
                $needs = 'other.Library >= 3.0.0', 'Some.Library >= 2.0.0'
                if ($id -ceq $names[1]) {
                    $target["$($names[0])/1.0.0"] = @{ type = 'project'; dependencies = @{ 'other.Library' = '3.0.0'; 'some.library' = '2.0.0' } }
                    $needs = @("$($names[0]) >= 1.0.0")
                }
                $assets = @{
                    targets                     = @{ 'net11.0' = $target }
                    libraries                   = $libraries
                    projectFileDependencyGroups = @{ 'net11.0' = $needs }
                    packageFolders              = @{ "$Path/nowhere/" = @{}; "$Path/nuget/" = @{} }
                    project                     = @{ version = '1.0.0'; restore = @{ projectPath = '/made-up/place.csproj' } }
                }
                New-Item -ItemType File -Path "$Path/$id/obj/project.assets.json" -Value ($assets | ConvertTo-Json -Depth 6) -Force | Out-Null
            }
        }

        function Edit-MadeUpProject {
            # Replaces a text in the project.assets.json of the AspNetCore project.
            param([string]$Path, [string]$Old, [string]$New)

            $file = "$Path/$($names[1])/obj/project.assets.json"
            $text = Get-Content -LiteralPath $file -Raw
            $text.Contains($Old) | Should-BeTrue
            Set-Content -LiteralPath $file -Value $text.Replace($Old, $New)
        }

        function Save-MadeUpRelease {
            # Writes two restored projects, their SBOMs into the folder sbom, and both packages. Change gets the text of the
            # AspNetCore package's SBOM, and gives the files that this package holds instead of it.
            param([string]$Path, [scriptblock]$Change = { , @('sbom.cdx.json', $args[0]) })

            Save-MadeUpProject -Path $Path
            & (Join-Path -Path $build -ChildPath 'New-Sbom.ps1') -SourcePath $Path -OutputPath "$Path/sbom"
            foreach ($id in $names) {
                $files = @(, @('sbom.cdx.json', (Get-Content -LiteralPath "$Path/sbom/$id.cdx.json" -Raw)))
                if ($id -ceq $names[1]) { $files = @(& $Change $files[0][1]) }
                Save-MadeUpPackage -Path "$Path/$id.1.0.0.nupkg" -Id $id -Commit $sha -Need '[1.0.0]' -Sbom $files
            }
        }

        function ConvertTo-Status {
            # One status of the commit, as GitHub gives it.
            param([string]$State, [string]$Hour, [string]$Creator = 'IronSloth', [string]$Context = 'release/security-review')

            @{ id = [int]$Hour; state = $State; context = $Context; created_at = "2027-01-01T${Hour}:00:00Z"; creator = @{ login = $Creator } } |
                ConvertTo-Json -Compress
        }
    }

    AfterAll {
        foreach ($name in $previous.Keys) {
            Remove-Item -Path "Function:global:$name"
            if ($previous[$name]) { Set-Item -Path "Function:global:$name" -Value $previous[$name].ScriptBlock }
        }
    }

    # Before Change, the step 'Upload the results' of the job test uploaded the artifact results of run 7. Its last line in
    # the log is of the second in which the step ended.
    It 'an artifact is <Name>' -ForEach @(
        @{ Name = 'taken from the step that uploaded it'; Problem = ''; Change = {} }
        @{ Name = 'taken when a later attempt lists its job again as a copy without a log'; Problem = ''
            Change = { $uploads = @{ Artifact = $null; Job = $upload.Job + @{}; Log = 404 }, $upload; $uploads[0].Job.id = 160406714999 }
        }

        @{ Name = 'refused when the run has none of that name'; Problem = 'has 0 artifacts results'; Change = { $upload.Artifact.name = 'Results' } }
        @{ Name = 'refused when the run has two of that name'; Problem = 'has 2 artifacts results'
            Change = { $uploads += Get-MadeUpUpload -Archive $archive -Id 17886886212 -JobId 160406714999 @origin }
        }
        @{ Name = 'refused when it has expired'; Problem = 'has 0 artifacts results'; Change = { $upload.Artifact.expired = $true } }
        @{ Name = 'refused when GitHub gives no SHA-256 for it'; Problem = 'gives no SHA-256'; Change = { $upload.Artifact.digest = $null } }

        @{ Name = 'refused when a step of another job uploaded it'; Problem = 'does not give the ID'
            Change = {
                $upload.Job.name = 'other'
                $uploads += Get-MadeUpUpload -Archive $archive -Id 17886886212 -JobId 160406714999 @origin
                $uploads[1].Artifact = $null
            }
        }
        @{ Name = 'refused when another step of the job uploaded it'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -replace '10:01:0\d', '10:00:30' }
        }
        @{ Name = 'refused when the step did not succeed'; Problem = "has no job test in which the step 'Upload the results' succeeded"
            Change = { $upload.Job.steps[1].conclusion = 'failure' }
        }

        @{ Name = 'refused when the log has a longer number that ends with its ID'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -replace 'ID is ', 'ID is 1' }
        }
        @{ Name = 'refused when the log has a longer number that starts with its ID'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -replace '(ID is \d+)', '${1}0' }
        }
        @{ Name = 'refused when the log has its ID and not its SHA-256'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -notmatch 'SHA256' }
        }
        @{ Name = 'refused when the log has both from before the step'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -replace '10:01:0\d', '10:00:59' }
        }
        @{ Name = 'refused when the log has both from after the step'; Problem = 'does not give the ID'
            Change = { $upload.Log = $upload.Log -replace '10:01:0\d', '10:01:03' }
        }

        @{ Name = 'refused when the download has another SHA-256'; Problem = 'does not have the SHA-256 that GitHub gives'
            Change = { $upload.Archive = "$target-other.zip"; Save-Archive -Path $upload.Archive -File @(, @('results.txt', 'other results')) }
        }
        @{ Name = 'refused when GitHub no longer keeps the file'; Problem = 'cannot be downloaded'; Change = { $upload.Archive = 410 } }
        @{ Name = 'refused when GitHub answers the log with an error'; Problem = 'it answered 500'; Change = { $upload.Log = 500 } }
        @{ Name = 'refused when GitHub answers the download with an error'; Problem = 'it answered 500'; Change = { $upload.Archive = 500 } }
    ) {
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $archive = "$target.zip"
        Save-Archive -Path $archive -File @(, @('results.txt', 'the results'))
        $origin = @{ Name = 'results'; JobName = 'test'; StepName = 'Upload the results' }
        $upload = Get-MadeUpUpload -Archive $archive -Id 17886886211 -JobId 160406714482 @origin
        $uploads = @($upload)
        . $Change
        $github.Answers = @{}
        Publish-MadeUpRun -RunId 7 -Upload $uploads

        $message = ''
        try { Save-JobArtifact -Repository 'owner/name' -RunId 7 @origin -Path $target }
        catch { $message = $_.Exception.Message }

        if ($Problem) {
            $message.Contains($Problem) | Should-Be $true -Because $message
            Test-Path -LiteralPath $target | Should-BeFalse
        }
        else {
            $message | Should-BeString ''
            Get-Content -LiteralPath (Join-Path -Path $target -ChildPath 'results.txt') | Should-BeString 'the results'
        }
    }

    It 'the packages are <Name>' -ForEach @(
        @{ Name = 'ready'; Change = {}; Problem = '' }
        @{ Name = 'refused when their CI run failed'; Problem = "has the conclusion 'failure'"
            Change = { $answers['ci.yml/runs'] = '{"workflow_runs":[{"id":7,"run_started_at":"2027-01-01","conclusion":"failure"}]}' }
        }
        @{ Name = 'refused when no push of the commit ran in CI'; Problem = 'No push of'; Change = { $answers['ci.yml/runs'] = '{"workflow_runs":[]}' } }
        @{ Name = 'refused when the tag exists'; Problem = 'already has the tag 1.0.0'; Change = { $answers['git/ref/tags/1.0.0'] = '{"ref":"refs/tags/1.0.0"}' } }
        @{ Name = 'refused when a later core package would do'; Problem = 'and not exactly [1.0.0]'; Change = { $package.Need = '1.0.0' } }
        @{ Name = 'refused when they come from another commit'; Problem = 'and not aaaa'; Change = { $package.Commit = 'b' * 40 } }

        @{ Name = 'ready when an earlier attempt published one of them'; Problem = ''
            Change = {
                $answers['IdentityModel/versions'] = '[{"name":"0.9.0","created_at":"2026-01-01T10:00:00Z"},{"name":"1.0.0","created_at":"2027-01-01T10:20:00Z"}]'
                $package.Feed = "already has the same $($names[0]) (file by file, in another archive)."
            }
        }
        @{ Name = 'refused when the feed has another package of that version'; Problem = 'and it is not the package of this release'
            Change = { $answers['AspNetCore/versions'] = '[{"name":"1.0.0","created_at":"2027-01-01T10:20:00Z"}]'; $package.PublishedCode = 'other code' }
        }
        @{ Name = 'refused when the feed had one of them before this run'; Problem = 'already has ValhallaTech.Security.IdentityModel 1.0.0 from before this run'
            Change = { $answers['IdentityModel/versions'] = '[{"name":"1.0.0","created_at":"2027-01-01T09:00:00Z"}]' }
        }
        @{ Name = 'refused when another run published one of them while this one waited'; Problem = 'already has ValhallaTech.Security.IdentityModel 1.0.0 from before this run'
            Change = {
                $answers['IdentityModel/versions'] = '[{"name":"1.0.0","created_at":"2027-01-01T10:20:00Z"}]'
                $answers['runs/11/jobs?filter=all'] = '{"jobs":[{"name":"gates","runner_id":5,"started_at":"2027-01-01T10:30:00Z"},{"name":"publish","runner_id":0,"started_at":"2027-01-01T10:00:00Z"}]}'
            }
        }
        @{ Name = 'refused when GitHub lists one of them and the feed does not give it'; Problem = 'but the feed does not give it'
            Change = { $answers['IdentityModel/versions'] = '[{"name":"1.0.0","created_at":"2027-01-01T10:20:00Z"}]'; $package.Hidden = $true }
        }

        @{ Name = 'ready when master moved on with the same workflow files'; Problem = ''
            Change = { $answers['git/ref/heads/master'] = "{`"object`":{`"sha`":`"$newer`"}}" }
        }
        @{ Name = 'refused when the workflow files on master changed'; Problem = 'the GitHub release could not be created'
            Change = {
                $answers['git/ref/heads/master'] = "{`"object`":{`"sha`":`"$newer`"}}"
                $answers["contents/.github?ref=$newer"] = '[{"name":"workflows","sha":"2222"}]'
            }
        }

        @{ Name = 'refused without the security approval'; Problem = 'has no status release/security-review'
            Change = { $answers["commits/$sha/statuses"] = ConvertTo-Status -State 'success' -Hour '10' -Context 'release/other' }
        }
        @{ Name = 'refused when the approval was withdrawn'; Problem = "The newest status release/security-review is 'failure'"
            Change = { $answers["commits/$sha/statuses"] = @((ConvertTo-Status -State 'success' -Hour '10'), (ConvertTo-Status -State 'failure' -Hour '11')) }
        }
        @{ Name = 'refused when somebody else approved last'; Problem = "was set by 'somebody' and not by IronSloth"
            Change = { $answers["commits/$sha/statuses"] = @((ConvertTo-Status -State 'success' -Hour '10'), (ConvertTo-Status -State 'success' -Hour '11' -Creator 'somebody')) }
        }
        @{ Name = 'ready when the approval came after a refusal'; Problem = ''
            Change = { $answers["commits/$sha/statuses"] = @((ConvertTo-Status -State 'success' -Hour '11'), (ConvertTo-Status -State 'failure' -Hour '10')) }
        }
    ) {
        $answers = @{
            'ci.yml/runs'                 = '{"workflow_runs":[{"id":7,"run_started_at":"2027-01-01","conclusion":"success"}]}'
            'git/ref/heads/master'        = "{`"object`":{`"sha`":`"$sha`"}}"
            "contents/.github?ref=$sha"   = '[{"name":"dependabot.yml","sha":"0000"},{"name":"workflows","sha":"1111"}]'
            "contents/.github?ref=$newer" = '[{"name":"workflows","sha":"1111"}]'
            "commits/$sha/statuses"       = ConvertTo-Status -State 'success' -Hour '10'
            # The job publish ran twice, and the first time counts.
            'runs/11/jobs?filter=all'     = '{"jobs":[{"name":"publish","runner_id":5,"started_at":"2027-01-01T11:00:00Z"},' +
            '{"name":"publish","runner_id":5,"started_at":"2027-01-01T10:10:00Z"},{"name":"gates","runner_id":5,"started_at":"2027-01-01T08:00:00Z"}]}'
        }
        $package = @{ Need = '[1.0.0]'; Commit = $sha; PublishedCode = 'code'; Feed = 'does not have 1.0.0 yet'; Hidden = $false }
        $env:GITHUB_RUN_ID = '11'
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        try {
            . $Change
            $made = New-Item -ItemType Directory -Path "$target-made"
            $github.Published = (New-Item -ItemType Directory -Path "$target-published").FullName
            foreach ($id in $names) {
                $same = @{ Id = $id; Commit = $package.Commit; Need = $package.Need }
                Save-MadeUpPackage -Path (Join-Path -Path $made -ChildPath "$id.1.0.0.nupkg") @same
                if ($package.Hidden) { continue }
                $published = Join-Path -Path $github.Published -ChildPath "$($id.ToLowerInvariant()).1.0.0.nupkg"
                Save-MadeUpPackage -Path $published -Code $package.PublishedCode -Time '2027-02-02' @same
            }
            $github.Answers = $answers
            [IO.Compression.ZipFile]::CreateFromDirectory($made.FullName, "$target-made.zip")
            $origin = @{ Name = 'nuget-packages'; JobName = 'pack'; StepName = 'Upload the packages' }
            Publish-MadeUpRun -RunId 7 -Upload (Get-MadeUpUpload -Archive "$target-made.zip" -Id 17887075405 -JobId 160407839041 @origin)

            $global:LASTEXITCODE = 0
            $output = @(& (Join-Path -Path $build -ChildPath 'Save-ReleasePackage.ps1') -Sha $sha -Version 1.0.0 -Path $target) -join "`n"
            $exitCode = $LASTEXITCODE
        }
        catch { $output = $_.Exception.Message; $exitCode = 1 }
        finally { $env:GITHUB_RUN_ID = $previousRun }

        $exitCode | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : "the feed $($package.Feed)") | Should-Be $true -Because $output
    }

    # Both libraries hold the text abc, and the hash is that of this text. Capital letters come before small ones.
    It 'New-Sbom.ps1 writes exactly this file' {
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        Save-MadeUpProject -Path $folder
        $expected = @'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "component": {
      "type": "library",
      "bom-ref": "pkg:nuget/ValhallaTech.Security.IdentityModel.AspNetCore@1.0.0",
      "name": "ValhallaTech.Security.IdentityModel.AspNetCore",
      "version": "1.0.0",
      "purl": "pkg:nuget/ValhallaTech.Security.IdentityModel.AspNetCore@1.0.0"
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:nuget/Some.Library@2.0.0",
      "name": "Some.Library",
      "version": "2.0.0",
      "purl": "pkg:nuget/Some.Library@2.0.0",
      "hashes": [
        {
          "alg": "SHA-512",
          "content": "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F"
        }
      ]
    },
    {
      "type": "library",
      "bom-ref": "pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0",
      "name": "ValhallaTech.Security.IdentityModel",
      "version": "1.0.0",
      "purl": "pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0"
    },
    {
      "type": "library",
      "bom-ref": "pkg:nuget/other.Library@3.0.0",
      "name": "other.Library",
      "version": "3.0.0",
      "purl": "pkg:nuget/other.Library@3.0.0",
      "hashes": [
        {
          "alg": "SHA-512",
          "content": "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "pkg:nuget/Some.Library@2.0.0",
      "dependsOn": [
        "pkg:nuget/other.Library@3.0.0"
      ]
    },
    {
      "ref": "pkg:nuget/ValhallaTech.Security.IdentityModel.AspNetCore@1.0.0",
      "dependsOn": [
        "pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0"
      ]
    },
    {
      "ref": "pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0",
      "dependsOn": [
        "pkg:nuget/Some.Library@2.0.0",
        "pkg:nuget/other.Library@3.0.0"
      ]
    },
    {
      "ref": "pkg:nuget/other.Library@3.0.0",
      "dependsOn": []
    }
  ]
}

'@.ReplaceLineEndings("`n")

        & (Join-Path -Path $build -ChildPath 'New-Sbom.ps1') -SourcePath $folder -OutputPath "$folder/sbom"

        # Read as Latin-1, so that each byte is a character and a byte order mark shows.
        $written = [IO.File]::ReadAllText("$folder/sbom/$($names[1]).cdx.json", [Text.Encoding]::Latin1)
        $written | Should-BeString $expected -CaseSensitive
    }

    It 'New-Sbom.ps1 stops when <Name>' -ForEach @(
        @{ Name = 'a project is not restored'; Problem = '*Run dotnet restore first.'
            Change = { Remove-Item -LiteralPath "$folder/$($names[1])/obj/project.assets.json" }
        }
        @{ Name = 'a project has a second target framework'; Problem = '*has more than one target framework*'
            Change = { Edit-MadeUpProject -Path $folder -Old '"targets": {' -New '"targets": { "net12.0": {},' }
        }
        @{ Name = 'NuGet resolved no version of something'; Problem = '*needs no.library, and NuGet resolved no version of it.'
            Change = { Edit-MadeUpProject -Path $folder -Old '"some.library":' -New '"no.library":' }
        }
        @{ Name = 'a package is only for the build'; Problem = 'some.library is only for the build, and this script cannot list it yet.'
            Change = {
                $frameworks = '"frameworks": { "net11.0": { "dependencies": { "some.library": { "suppressParent": "All" } } } },'
                Edit-MadeUpProject -Path $folder -Old '"project": {' -New "`"project`": { $frameworks"
            }
        }
        @{ Name = 'the file of a package is gone'; Problem = '*do not hold the package file of Some.Library/2.0.0.'
            Change = { Remove-Item -LiteralPath "$folder/nuget/some.library" -Recurse }
        }
    ) {
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        Save-MadeUpProject -Path $folder
        . $Change

        { & (Join-Path -Path $build -ChildPath 'New-Sbom.ps1') -SourcePath $folder -OutputPath "$folder/sbom" } | Should-Throw -ExceptionMessage $Problem
    }

    # Change gets the right text, and gives the files that the package holds.
    It 'an SBOM that <Name>' -ForEach @(
        @{ Name = 'is the file that New-Sbom.ps1 writes passes'; Problem = ''; Change = { , @('sbom.cdx.json', $args[0]) } }
        @{ Name = 'is missing is refused'; Problem = 'holds no sbom.cdx.json'; Change = {} }
        @{ Name = 'is empty is refused'; Problem = 'holds no sbom.cdx.json'; Change = { , @('sbom.cdx.json', '') } }
        @{ Name = 'is there twice is refused'; Problem = 'holds no sbom.cdx.json'; Change = { @('sbom.cdx.json', $args[0]), @('sbom.cdx.json', 'text') } }
        @{ Name = 'has another letter case in its file name is refused'; Problem = 'holds no sbom.cdx.json'; Change = { , @('SBOM.cdx.json', $args[0]) } }
        @{ Name = 'has another version is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', $args[0].Replace('2.0.0', '2.0.1')) } }
        @{ Name = 'has an added key is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', $args[0].Replace('"version": 1,', '"version": 1, "extra": 1,')) } }
        @{ Name = 'has another letter case in a key is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', $args[0].Replace('"components"', '"Components"')) } }
        @{ Name = 'has an array around it is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', "[$($args[0])]") } }
        @{ Name = 'has an invisible character is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', $args[0].Replace('Some.Library', "Some.Library`u{200B}")) } }
        @{ Name = 'has another encoding is refused'; Problem = 'is not the file'; Change = { , @('sbom.cdx.json', [Text.Encoding]::Unicode.GetBytes($args[0])) } }
    ) {
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        Save-MadeUpRelease -Path $folder -Change $Change

        $output = @(& (Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $folder -Sha $sha -SourcePath $folder) -join "`n"

        $LASTEXITCODE | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : 'PASS') | Should-Be $true -Because $output
    }

    # The packages hold what New-Sbom.ps1 wrote. They are also compared with NuGet's own reading of the restore.
    It 'what New-Sbom.ps1 writes is refused when <Name>' -ForEach @(
        @{ Name = 'NuGet lists another version'; Problem = 'does not write that ValhallaTech.Security.IdentityModel lists pkg:nuget/other.Library@3.0.1'
            Change = { $nuget.Libraries['other.Library'] = '3.0.1' }
        }
        @{ Name = 'it lists a package that NuGet does not'; Problem = 'AspNetCore lists pkg:nuget/new.library@4.0.0, and NuGet does not say so'
            Change = {
                Edit-MadeUpProject -Path $folder -Old '"targets": {' -New '"targets": { "net11.0": { "new.library/4.0.0": { "type": "project" } } }, "unused": {'
                Edit-MadeUpProject -Path $folder -Old '"libraries": {' -New '"libraries": { "new.library/4.0.0": { "type": "project" },'
                Edit-MadeUpProject -Path $folder -Old "$($names[0]) >= 1.0.0" -New 'new.library >= 4.0.0'
            }
        }
        @{ Name = 'the package states other direct dependencies'; Problem = 'AspNetCore needs pkg:nuget/other.Library@3.0.0, and NuGet does not say so'
            Change = { Edit-MadeUpProject -Path $folder -Old "$($names[0]) >= 1.0.0`"" -New "$($names[0]) >= 1.0.0`", `"other.Library >= 3.0.0`"" }
        }
        @{ Name = 'the package has another version'; Problem = 'AspNetCore is about pkg:nuget/ValhallaTech.Security.IdentityModel.AspNetCore@0.9.0, and'
            Change = { Edit-MadeUpProject -Path $folder -Old '"version": "1.0.0"' -New '"version": "0.9.0"' }
        }
    ) {
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        Save-MadeUpRelease -Path $folder
        . $Change

        $output = @(& (Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $folder -Sha $sha -SourcePath $folder) -join "`n"

        $LASTEXITCODE | Should-Be 1 -Because $output
        $output.Contains($Problem) | Should-Be $true -Because $output
    }

    It 'without the comparison, which a caller has to ask for, an SBOM that <Name>' -ForEach @(
        @{ Name = 'holds anything passes'; Problem = ''; Change = { , @('sbom.cdx.json', 'text') } }
        @{ Name = 'is missing is refused'; Problem = 'holds no sbom.cdx.json'; Change = {} }
        @{ Name = 'is empty is refused'; Problem = 'holds no sbom.cdx.json'; Change = { , @('sbom.cdx.json', '') } }
    ) {
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        Save-MadeUpRelease -Path $folder -Change $Change
        $script = Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1'

        { & $script -PackagePath $folder -Sha $sha } | Should-Throw -ExceptionMessage 'Give either SourcePath or ComparedInCi.'
        { & $script -PackagePath $folder -Sha $sha -SourcePath $folder -ComparedInCi } | Should-Throw -ExceptionMessage 'Give either SourcePath or ComparedInCi.'
        $output = @(& $script -PackagePath $folder -Sha $sha -ComparedInCi) -join "`n"

        $LASTEXITCODE | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : 'did not compare their SBOMs') | Should-Be $true -Because $output
    }

    # The package that CI built holds lib/a.dll with the text one, and lib/b.dll with the text two.
    It 'a package on the feed with <Name> is <Expected>' -ForEach @(
        @{ Name = 'the same bytes'; Expected = 'the same (byte for byte)'; Feed = $null }
        @{ Name = 'the same files in another archive'; Expected = 'the same (file by file, in another archive)'; Feed = @('lib/b.dll', 'two'), @('lib/a.dll', 'one') }
        @{ Name = 'a renamed file'; Expected = 'another one'; Feed = @('lib/c.dll', 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'an invisible character in a path'; Expected = 'another one'; Feed = @("lib/a`u{200B}.dll", 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'a path in capitals'; Expected = 'another one'; Feed = @('LIB/a.dll', 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'a line break in a path'; Expected = 'another one'; Feed = @("lib/a.dll`n", 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'two files in one path'; Expected = 'another one'; Feed = , @("lib/a.dll <hash of one>`nlib/b.dll", 'two') }
        @{ Name = 'a missing file'; Expected = 'another one'; Feed = , @('lib/a.dll', 'one') }
        @{ Name = 'an added file'; Expected = 'another one'; Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('lib/c.dll', 'three') }
        @{ Name = 'an added file .signature.p7s'; Expected = 'another one'; Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('.signature.p7s', 'three') }
        @{ Name = 'changed content'; Expected = 'another one'; Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'three') }
        @{ Name = 'a path that stands twice'; Expected = 'another one'; Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('lib/b.dll', 'two') }
        @{ Name = 'another version only'; Expected = 'not there'; Feed = 'none' }
    ) {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $built = Join-Path -Path $folder -ChildPath 'Some.Package.1.0.0.nupkg'
        Save-Archive -Path $built -File @('lib/a.dll', 'one'), @('lib/b.dll', 'two')
        $github.Published = (New-Item -ItemType Directory -Path (Join-Path -Path $folder -ChildPath 'feed')).FullName
        $published = Join-Path -Path $github.Published -ChildPath 'some.package.1.0.0.nupkg'
        if ($null -eq $Feed) { Copy-Item -LiteralPath $built -Destination $published }
        elseif ($Feed -is [string]) { Copy-Item -LiteralPath $built -Destination $published.Replace('1.0.0', '1.0.1') }
        else {
            $hash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('one')))
            Save-Archive -Path $published -Time '2027-02-02' -File @($Feed | ForEach-Object { , @($_[0].Replace('<hash of one>', $hash), $_[1]) })
        }

        $result = Compare-PublishedPackage -Package (Get-Item -LiteralPath $built) -Version '1.0.0'

        $answer = $result.IsSame ? "the same ($($result.Match))" : $result.IsThere ? 'another one' : 'not there'
        $answer | Should-BeString $Expected -CaseSensitive
        $result.Id | Should-BeString 'Some.Package' -CaseSensitive
    }

    It 'a path that stands twice in <Name> gives one false' -ForEach @(
        @{ Name = 'the first package'; First = 2; Second = 1 }
        @{ Name = 'the second package'; First = 1; Second = 2 }
        @{ Name = 'both packages'; First = 2; Second = 2 }
    ) {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $github.Published = (New-Item -ItemType Directory -Path (Join-Path -Path $folder -ChildPath 'feed')).FullName
        $published = Join-Path -Path $github.Published -ChildPath 'some.package.1.0.0.nupkg'
        $built = Join-Path -Path $folder -ChildPath 'Some.Package.1.0.0.nupkg'
        # The times differ, so that the two archives never have the same bytes.
        Save-Archive -Path $published -Time '2027-02-02' -File @(1..$First | ForEach-Object { , @('lib/a.dll', 'one') })
        Save-Archive -Path $built -File @(1..$Second | ForEach-Object { , @('lib/a.dll', 'one') })

        $answer = @(Test-PackageFile -Path $published -OtherPath $built)
        $result = Compare-PublishedPackage -Package (Get-Item -LiteralPath $built) -Version '1.0.0'

        $answer.Count | Should-Be 1
        $answer[0] | Should-HaveType ([bool])
        $answer[0] | Should-Be $false
        $result.IsSame | Should-Be $false
    }

    # The feed was empty before the push. Core and AspNetCore say what it has after that, and Later what it gets while the
    # script waits.
    It 'after the push, the release <Name>' -ForEach @(
        @{ Name = 'goes on when the feed has both packages'; Core = 'code'; AspNetCore = 'code'; Later = ''; WaitMinutes = 5; Expected = 'PASS PASS' }
        @{ Name = 'stops when somebody else published a package first'; Core = 'other code'; AspNetCore = 'code'; Later = ''; WaitMinutes = 5
            Expected = 'FAIL The feed has another ValhallaTech.Security.IdentityModel 1.0.0 PASS'
        }
        @{ Name = 'goes on when a package shows up late'; Core = 'code'; AspNetCore = ''; Later = 'code'; WaitMinutes = 5; Expected = 'PASS PASS' }
        @{ Name = 'stops when the package that shows up late is another one'; Core = 'code'; AspNetCore = ''; Later = 'other code'; WaitMinutes = 5
            Expected = 'PASS FAIL The feed has another ValhallaTech.Security.IdentityModel.AspNetCore 1.0.0'
        }
        @{ Name = 'stops when a package does not show up'; Core = 'code'; AspNetCore = ''; Later = ''; WaitMinutes = 0
            Expected = 'PASS FAIL The feed does not show ValhallaTech.Security.IdentityModel.AspNetCore 1.0.0'
        }
    ) {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $feed = (New-Item -ItemType Directory -Path (Join-Path -Path $folder -ChildPath 'feed')).FullName
        $github.Published = $feed
        $publish = {
            param([string]$Id, [string]$Code)
            $target = Join-Path -Path $feed -ChildPath "$($Id.ToLowerInvariant()).1.0.0.nupkg"
            if ($Code) { Save-MadeUpPackage -Path $target -Id $Id -Commit $sha -Need '[1.0.0]' -Code $Code }
        }
        foreach ($id in $names) {
            Save-MadeUpPackage -Path (Join-Path -Path $folder -ChildPath "$id.1.0.0.nupkg") -Id $id -Commit $sha -Need '[1.0.0]'
        }
        & $publish $names[0] $Core
        & $publish $names[1] $AspNetCore
        $github.Later = { & $publish $names[1] $Later }
        try {
            $output = @(& (Join-Path -Path $build -ChildPath 'Test-PublishedPackage.ps1') -PackagePath $folder -Version 1.0.0 -WaitMinutes $WaitMinutes)
            $exitCode = $LASTEXITCODE
        }
        finally { $github.Later = {} }

        $lines = $output | ForEach-Object { $_ -match '^(PASS|FAIL)   (The feed (?:has another|does not show) \S+ 1\.0\.0)?' ? $Matches[0].Trim() -replace '\s+', ' ' : $_ }
        $lines -join ' ' | Should-BeString $Expected -CaseSensitive
        $exitCode | Should-Be ($Expected -eq 'PASS PASS' ? 0 : 1)
    }

    # CI ran twice for the commit of the tag, and only the later run succeeded.
    It 'the packages of a tag are <Name>' -ForEach @(
        @{ Name = 'ready'; Change = {}; Problem = '' }
        @{ Name = 'refused when there is no such tag'; Problem = 'GitHub gives no commit for the tag 1.0.0'; Change = { $answers.Remove('commits/tags/1.0.0') } }
        @{ Name = 'refused when GitHub gives no commit ID for the tag'; Problem = "gives 'master' as the commit"
            Change = { $answers['commits/tags/1.0.0'] = '{"sha":"master"}' }
        }
        @{ Name = 'refused when the CI runs cannot be read'; Problem = 'cannot be read'; Change = { $answers.Remove($runs) } }
        @{ Name = 'refused when no push of the commit ran in CI'; Problem = 'No push of'; Change = { $answers[$runs] = '{"workflow_runs":[]}' } }
        @{ Name = 'refused when the newest CI run failed'; Problem = "CI run 7 of $('a' * 40) has the conclusion 'failure'"
            Change = { $answers[$runs] = $answers[$runs].Replace('failure', 'x').Replace('success', 'failure').Replace('x', 'success') }
        }
        @{ Name = 'refused when one is missing'; Problem = "are 'ValhallaTech.Security.IdentityModel.1.0.0.nupkg', and not"; Change = { $files = $files[0] } }
        @{ Name = 'refused when there is another file in a folder'; Problem = 'notes.txt'; Change = { $files += 'more/notes.txt' } }
        @{ Name = 'refused when the folder already holds packages'; Problem = 'already holds packages'
            Change = { New-Item -ItemType File -Path "$target/some.nupkg" -Force | Out-Null }
        }
    ) {
        $runs = "ci.yml/runs?head_sha=$sha&event=push&branch=master&"
        $answers = @{
            'commits/tags/1.0.0' = "{`"sha`":`"$sha`"}"
            $runs                = '{"workflow_runs":[{"id":6,"run_started_at":"2027-01-01T09:00:00Z","conclusion":"failure"},' +
            '{"id":7,"run_started_at":"2027-01-01T10:00:00Z","conclusion":"success"}]}'
        }
        $files = $names | ForEach-Object { "$_.1.0.0.nupkg" }
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        . $Change
        Save-Archive -Path "$target.zip" -File @($files | ForEach-Object { , @($_, 'a package') })
        $github.Answers = $answers
        $origin = @{ Name = 'nuget-packages'; JobName = 'pack'; StepName = 'Upload the packages' }
        Publish-MadeUpRun -RunId 7 -Upload (Get-MadeUpUpload -Archive "$target.zip" -Id 17887075405 -JobId 160407839041 @origin)

        try {
            $output = @(& (Join-Path -Path $build -ChildPath 'Save-TaggedPackage.ps1') -Version 1.0.0 -Path $target) -join "`n"
            $exitCode = $LASTEXITCODE
        }
        catch { $output = $_.Exception.Message; $exitCode = 1 }

        $exitCode | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : 'PASS   CI run 7 built') | Should-Be $true -Because $output
        if (-not $Problem) { (Get-ChildItem -LiteralPath $target | Sort-Object -Property Name).Name | Should-BeCollection $files }
    }

    # Both packages that were pushed hold lib/a.dll with the text one, and lib/b.dll with the text two. nuget.org has the
    # first one with its signature. Feed is what it has of the second one, and Later what it has after the script waited.
    # Without Later, the script must not wait, and with it only once.
    It 'on nuget.org, a package <Name>' -ForEach @(
        @{ Name = 'with the same files is the same'; Expected = 'PASS   nuget.org has the same {0}.'; Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'with .signature.p7s added is the same'; Expected = 'PASS   nuget.org has the same {0}.'
            Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('.signature.p7s', 'signature')
        }
        @{ Name = 'with a changed file is another one'; Expected = 'FAIL   nuget.org has another {0} than'
            Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'three'), @('.signature.p7s', 'signature')
        }
        @{ Name = 'with an extra file is another one'; Expected = 'FAIL   nuget.org has another {0} than'
            Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('lib/c.dll', 'three'), @('.signature.p7s', 'signature')
        }
        @{ Name = 'with a missing file is another one'; Expected = 'FAIL   nuget.org has another {0} than'
            Feed = @('lib/a.dll', 'one'), @('.signature.p7s', 'signature')
        }
        @{ Name = 'with .signature.p7s in another folder is another one'; Expected = 'FAIL   nuget.org has another {0} than'
            Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('lib/.signature.p7s', 'signature')
        }
        @{ Name = 'with .signature.p7s in capitals is another one'; Expected = 'FAIL   nuget.org has another {0} than'
            Feed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two'), @('.SIGNATURE.P7S', 'signature')
        }
        @{ Name = 'can show up late'; Expected = 'PASS   nuget.org has the same {0}.'; Later = @('lib/a.dll', 'one'), @('lib/b.dll', 'two') }
        @{ Name = 'that shows up late can be another one'; Expected = 'FAIL   nuget.org has another {0} than'; Later = , @('lib/a.dll', 'one') }
        @{ Name = 'can come after a server error'; Expected = 'PASS   nuget.org has the same {0}.'; Status = 500
            Later = @('lib/a.dll', 'one'), @('lib/b.dll', 'two')
        }
        @{ Name = 'can come after an answer that is no package'; Expected = 'PASS   nuget.org has the same {0}.'; Feed = 'no package'
            Later = @('lib/a.dll', 'one'), @('lib/b.dll', 'two')
        }
        @{ Name = 'that never shows up is an error'; WaitMinutes = 0; Expected = 'FAIL   nuget.org does not give {0} after 0 minutes (it answered 404).' }
    ) {
        $row = $_.Clone()
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $github.Published = (New-Item -ItemType Directory -Path (Join-Path -Path $folder -ChildPath 'nuget.org')).FullName
        $first, $second = $names | ForEach-Object { Join-Path -Path $github.Published -ChildPath "$($_.ToLowerInvariant()).1.0.0.nupkg" }
        $pushed = @('lib/a.dll', 'one'), @('lib/b.dll', 'two')
        foreach ($name in $names) { Save-Archive -Path (Join-Path -Path $folder -ChildPath "$name.1.0.0.nupkg") -File $pushed }
        Save-Archive -Path $first -Time '2027-02-02' -File ($pushed + , @('.signature.p7s', 'signature'))
        if ($row['Feed'] -is [string]) { Set-Content -LiteralPath $second -Value $row.Feed }
        elseif ($row['Feed']) { Save-Archive -Path $second -Time '2027-02-02' -File $row.Feed }

        $github.FeedStatus = $row['Status'] ?? 200
        $github.Later = {
            if (-not $row['Later']) { throw 'The script waited.' }
            $github.FeedStatus = 200
            Remove-Item -LiteralPath $second -ErrorAction Ignore
            Save-Archive -Path $second -Time '2027-02-02' -File $row.Later
            $row.Later = $null
        }
        try {
            $output = @(& (Join-Path -Path $build -ChildPath 'Test-NuGetOrgPackage.ps1') -PackagePath $folder -Version 1.0.0 -WaitMinutes ($row['WaitMinutes'] ?? 5))
            $exitCode = $LASTEXITCODE
        }
        finally { $github.Later = {}; $github.FeedStatus = 200 }

        $output.Count | Should-Be 2
        $output[0] | Should-BeString "PASS   nuget.org has the same $($names[0]).1.0.0.nupkg." -CaseSensitive
        $output[1].StartsWith(($Expected -f "$($names[1]).1.0.0.nupkg"), 'Ordinal') | Should-Be $true -Because $output[1]
        $exitCode | Should-Be ($Expected.StartsWith('PASS') ? 0 : 1)
    }

    It 'without packages, there is nothing to compare with nuget.org' {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName

        { & (Join-Path -Path $build -ChildPath 'Test-NuGetOrgPackage.ps1') -PackagePath $folder -Version 1.0.0 } | Should-Throw -ExceptionMessage '*holds no packages.'
    }

    It '<Script> refuses the version <Version>' -ForEach @(
        foreach ($script in 'Save-TaggedPackage.ps1', 'Test-NuGetOrgPackage.ps1') {
            foreach ($version in '1.0', '1.0.0-rc.1', "1.0.0`n") { @{ Script = $script; Version = $version } }
        }
    ) {
        $parameters = @{ Version = $Version; ($Script -like 'Save*' ? 'Path' : 'PackagePath') = "$TestDrive/nowhere" }

        { & (Join-Path -Path $build -ChildPath $Script) @parameters } | Should-Throw -ExceptionMessage "Cannot validate argument on parameter 'Version'*"
    }

    # What each attempt left for a system: a report that is good, void or expired, or none. Gone is a report that GitHub
    # no longer lists, and copy is a job that the attempt did not repeat.
    It 'the speed reports are those of the first valid run<Name>' -ForEach @(
        @{ Name = ''; Expected = 'speed-linux-2 speed-windows-1'; Attempts = @(
                @{ StartedAt = '2027-01-01T10:00:00Z'; windows = 'good'; linux = 'none' }
                @{ StartedAt = '2027-01-01T11:00:00Z'; windows = 'good'; linux = 'good' })
        }
        @{ Name = ' that started after an expired report was gone'; Expected = 'speed-linux-1 speed-windows-3'; Attempts = @(
                @{ StartedAt = '2027-01-01T10:00:00Z'; windows = 'expired'; linux = 'good' }
                @{ StartedAt = '2027-01-01T11:00:00Z'; windows = 'good'; linux = 'expired' }
                @{ StartedAt = '2027-05-01T10:00:00Z'; windows = 'good'; linux = 'good' })
        }
        @{ Name = ' that started after a report was no longer listed'; Expected = 'speed-linux-1 speed-windows-3'; Attempts = @(
                @{ StartedAt = '2026-01-01T10:00:00Z'; windows = 'gone'; linux = 'good' }
                @{ StartedAt = '2026-01-01T11:00:00Z'; windows = 'good'; linux = 'gone' }
                @{ StartedAt = '2026-05-01T10:00:00Z'; windows = 'good'; linux = 'good' })
        }
        @{ Name = ', and a job that was not repeated is no run'; Expected = 'speed-linux-1 speed-windows-3'; Attempts = @(
                @{ StartedAt = '2026-01-01T10:00:00Z'; windows = 'void'; linux = 'good' }
                @{ StartedAt = '2026-01-01T11:00:00Z'; windows = 'copy'; linux = 'good' }
                @{ StartedAt = '2026-01-01T12:00:00Z'; windows = 'good'; linux = 'copy' })
        }
    ) {
        $commit = & git -C $build rev-parse HEAD
        $answers = @{
            'speed.yml/runs' = @{ id = 9; event = 'workflow_dispatch'; run_attempt = $Attempts.Count; head_sha = $commit
                head_repository = @{ full_name = 'IronSloth/IdentityModel-Supa' }
            } | ConvertTo-Json -Compress
        }
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $uploads = @()
        for ($number = 1; $number -le $Attempts.Count; $number++) {
            $attempt = $Attempts[$number - 1]
            $answers["9/attempts/$number"] = "{`"run_started_at`":`"$($attempt.StartedAt)`"}"
            $answers["9/attempts/$number/jobs"] = foreach ($system in 'windows', 'linux') {
                $state = $attempt[$system]
                $report = "speed-$system-$number"
                $ratio = $state -eq 'void' ? '1.50' : '1.00'
                Save-Archive -Path "$target-$report.zip" -File @(, @("speed-$system.csv", "operation,controlRatio`n$report,$ratio`nno control,`n"))

                $id = 17880000000 + $uploads.Count
                $origin = @{ Name = $report; JobName = "speed-$system"; StepName = 'Upload the report' }
                $upload = Get-MadeUpUpload -Archive "$target-$report.zip" -Id $id -JobId (160400000000 + $uploads.Count) @origin
                $upload.Artifact += @{ expires_at = '2027-04-01T00:00:00Z' }
                $upload.Artifact.expired = $state -eq 'expired'
                if ($state -notin 'good', 'void', 'expired') { $upload.Artifact = $null; $upload.Log = 404 }
                $upload.Job += @{
                    conclusion   = $state -eq 'none' ? 'failure' : 'success'
                    completed_at = $state -eq 'copy' ? '2026-01-01T10:30:00Z' : '2028-01-01T00:00:00Z'
                }
                $uploads += $upload
                $upload.Job | ConvertTo-Json -Compress
            }
        }
        $github.Answers = $answers
        Publish-MadeUpRun -RunId 9 -Upload $uploads

        & (Join-Path -Path $build -ChildPath 'Save-SpeedReport.ps1') -Sha $commit -Path $target | Out-Null

        $first = Get-ChildItem -LiteralPath $target | Sort-Object -Property Name | ForEach-Object { (Import-Csv -LiteralPath $_.FullName)[0].operation }
        ($first -join ' ') | Should-BeString $Expected
    }
}

Describe 'Test-TestFirst' {
    # A small repository with one chain. A stand-in for dotnet writes the results that the commit holds in results.txt,
    # one test on each line: the class, the method, the name, and the type of its exception when it failed.
    BeforeAll {
        $script:standIn = @'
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
        $script:chain = @{
            chain = 'A'; runner = 'dotnet'; testsCommit = @{ subjectPrefix = 'test(WI-1):'; line = 'Chain: A' }
            acceptance = @('AC-1'); unitTestClasses = @('PartTests'); otherUnitTestClasses = @()
            guards = @(@{ criterion = 'AC-1'; name = 'AC-1: is off'; reason = 'Made up' })
            outsideTheChain = @(@{ class = 'HelperTests'; reason = 'Made up' })
        }
        $script:kept = 'public class OldTests { [Fact] public void Kept() { } '
        $assertion = 'Xunit.Sdk.XunitException'
        $script:goodRed = @("NewTests|Works|AC-1: works|$assertion", 'NewTests|IsOff|AC-1: is off|', "PartTests|Reads|reads|$assertion",
            'HelperTests|Helps|helps|', 'OldTests|Kept|kept|')
    }

    It 'reports <Name>' -ForEach @(
        @{ Name = 'a chain that was done tests first'; Change = {}; ExitCode = 0; Problem = '' }
        @{ Name = 'a test that passed when it was added'; ExitCode = 1; Problem = "'AC-1: works', which was 'passed' when it was added"
            Change = { $results.Red[0] = 'NewTests|Works|AC-1: works|' }
        }
        @{ Name = 'a test that failed for another reason'; ExitCode = 1; Problem = "'reads', which was 'failed-otherwise' when it was added"
            Change = { $results.Red[2] = 'PartTests|Reads|reads|System.NullReferenceException' }
        }
        @{ Name = 'tests that did not compile'; ExitCode = 1; Problem = "which was 'not-compiled' when it was added"
            Change = { $results.Red = @('does not compile') }
        }
        @{ Name = 'a guard that no longer exists'; ExitCode = 1; Problem = "names the guard 'AC-1: is off'"
            Change = { $results.Red[1] = "NewTests|IsOff|AC-1: is off|$assertion" }
        }
        @{ Name = 'a test that fails at HEAD'; ExitCode = 1; Problem = "'reads', which is 'failed' at HEAD"
            Change = { $results.Green[2] = "PartTests|Reads|reads|$assertion" }
        }
        @{ Name = 'a test that is gone at HEAD'; ExitCode = 1; Problem = "'AC-1: works', which is 'missing' at HEAD"
            Change = { $results.Green = $results.Green[1..4] }
        }
        @{ Name = 'a unit test class without a test'; ExitCode = 1; Problem = 'has no test in GoneTests.'
            Change = { $plan.otherUnitTestClasses = @('GoneTests') }
        }
        @{ Name = 'a tests commit without a new test'; ExitCode = 1; Problem = 'has no test, so nothing shows that the tests came first'
            Change = { $results.Red = @('OldTests|Kept|kept|') }
        }
    ) {
        $results = @{ Red = @($goodRed); Green = @($goodRed -replace '\|[\w.]+Exception$', '|') }
        $plan = $chain.Clone()
        . $Change
        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $files = @{
            'build/Test-TestFirst.ps1' = Get-Content -LiteralPath (Join-Path -Path $build -ChildPath 'Test-TestFirst.ps1') -Raw
            'build/test-first.json'    = @{ chains = @($plan) } | ConvertTo-Json -Depth 5
            'test/Some.Tests/Old.cs'   = "$kept }"
            'results.txt'              = ''
        }
        Add-Commit -Folder $folder -File $files -Message 'chore: start' | Out-Null
        $testFiles = @{
            'test/Some.Tests/New.cs' = "public class NewTests { [Fact] }`npublic class PartTests { }`npublic class HelperTests { }"
            # A commit may change a test that was already there. That one does not count.
            'test/Some.Tests/Old.cs' = "$kept /* changed */ }"
            'results.txt'            = $results.Red
        }
        $testsCommit = Add-Commit -Folder $folder -File $testFiles -Message 'test(WI-1): add the tests', 'Chain: A'
        Add-Commit -Folder $folder -File @{ 'results.txt' = $results.Green; 'src/a.cs' = 'code' } -Message 'feat: add the code' | Out-Null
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
