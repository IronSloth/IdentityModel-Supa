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
    # without an answer does not exist. A stand-in for the feed gives the packages in the folder Published. Nothing here
    # waits: a script that would sleep runs Later instead.
    BeforeAll {
        . (Join-Path -Path $build -ChildPath 'Compare-PublishedPackage.ps1')
        $script:sha = 'a' * 40
        $script:newer = 'c' * 40
        $script:names = 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore'
        $script:previous = @{}
        foreach ($name in 'gh', 'Invoke-WebRequest', 'Start-Sleep') { $previous[$name] = Get-Item -Path "Function:global:$name" -ErrorAction Ignore }
        $script:previousRun = $env:GITHUB_RUN_ID

        $github = @{ Later = {} }
        $script:github = $github
        Set-Item -Path 'Function:global:gh' -Value {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'auth') { return 'made-up' }
            if ($args[0] -eq 'run') {
                $folder = New-Item -ItemType Directory -Path $args[[Array]::IndexOf($args, '--dir') + 1] -Force
                & $github.Download $folder.FullName $args[[Array]::IndexOf($args, '--name') + 1]
                return
            }
            $address = @($args -like 'repos/*') + @($args -like 'users/*') | Select-Object -First 1
            $key = $github.Answers.Keys | Where-Object { $address.Contains($_) } | Sort-Object -Property Length -Descending | Select-Object -First 1
            if ($key) { return $github.Answers[$key] }
            $global:LASTEXITCODE = 1
            'gh: Not Found (HTTP 404)'
        }.GetNewClosure()
        Set-Item -Path 'Function:global:Invoke-WebRequest' -Value {
            $address = $args[[Array]::IndexOf($args, '-Uri') + 1]
            if ($address -like '*/index.json') {
                return @{ Content = '{"resources":[{"@id":"https://feed.test/download","@type":"PackageBaseAddress/3.0.0"}]}' }
            }
            if ($address -cne $address.ToLowerInvariant()) { throw "The feed does not know $address." }
            $file = Join-Path -Path $github.Published -ChildPath ($address -split '/')[-1]
            if (-not (Test-Path -LiteralPath $file)) { return @{ StatusCode = 404 } }
            Copy-Item -LiteralPath $file -Destination $args[[Array]::IndexOf($args, '-OutFile') + 1]
            @{ StatusCode = 200 }
        }.GetNewClosure()
        Set-Item -Path 'Function:global:Start-Sleep' -Value { & $github.Later }.GetNewClosure()

        function Save-Archive {
            # Writes an archive with the given files, each as a path and its text. A path can come twice.
            param([string]$Path, [object[]]$File, [datetime]$Time = '2027-01-01')

            $archive = [IO.Compression.ZipFile]::Open($Path, 'Create')
            foreach ($item in $File) {
                $entry = $archive.CreateEntry($item[0])
                $entry.LastWriteTime = $Time
                $writer = [IO.StreamWriter]::new($entry.Open())
                $writer.Write($item[1])
                $writer.Dispose()
            }
            $archive.Dispose()
        }

        function Get-MadeUpComponent {
            # A component of an SBOM, with the package URL that fits its name and version.
            param([string]$Ref, [string]$Name, [string]$Version)

            @{ 'bom-ref' = $Ref; name = $Name; version = $Version; purl = "pkg:nuget/$Name@$Version" }
        }

        function Get-MadeUpSbom {
            # The correct SBOM of a made-up package. The AspNetCore package needs the core one, and that needs a library.
            param([string]$Id)

            $self = Get-MadeUpComponent -Ref 'self' -Name $Id -Version '1.0.0'
            $core = Get-MadeUpComponent -Ref 'core' -Name $names[0] -Version '1.0.0'
            $library = Get-MadeUpComponent -Ref 'library' -Name 'Some.Library' -Version '2.0.0'
            $isCore = $Id -ceq $names[0]
            @{
                bomFormat    = 'CycloneDX'
                metadata     = @{ component = $self }
                components   = $isCore ? @($library) : @($core, $library)
                dependencies = @(
                    @{ ref = 'self'; dependsOn = @($isCore ? 'library' : 'core') }
                    if (-not $isCore) { @{ ref = 'core'; dependsOn = @('library') } }
                    @{ ref = 'library'; dependsOn = @() }
                )
            }
        }

        function Save-MadeUpPackage {
            # Writes a package with one assembly. The time is only in the archive, and not in a file of the package. An
            # empty text for the SBOM leaves out that file.
            param([string]$Path, [string]$Id, [string]$Commit, [string]$Need, [string]$Code = 'code', [datetime]$Time = '2027-01-01',
                [string]$Sbom = (Get-MadeUpSbom -Id $Id | ConvertTo-Json -Depth 5))

            $dependency = $Id -like '*AspNetCore' ? "id=`"$($names[0])`" version=`"$Need`"" : 'id="Some.Library" version="2.0.0"'
            $details = "<package><metadata><id>$Id</id><version>1.0.0</version><repository commit=`"$Commit`" />" +
            "<dependencies><dependency $dependency /></dependencies></metadata></package>"
            $files = @("$Id.nuspec", $details), @("lib/net11.0/$Id.dll", $Code)
            if ($Sbom) { $files += , @('sbom.cdx.json', $Sbom) }
            Save-Archive -Path $Path -Time $Time -File $files
        }

        function Save-MadeUpRelease {
            # Writes both packages, and beside them what NuGet resolved for each project. Sbom is that of the AspNetCore one.
            param([string]$Path, [string]$Sbom = (Get-MadeUpSbom -Id $names[1] | ConvertTo-Json -Depth 5))

            $library = @{ 'Some.Library/2.0.0' = @{ type = 'package' } }
            $core = @{ "$($names[0])/1.0.0" = @{ type = 'project'; dependencies = @{ 'Some.Library' = '2.0.0' } } }
            foreach ($id in $names) {
                $text = $id -ceq $names[1] ? $Sbom : (Get-MadeUpSbom -Id $id | ConvertTo-Json -Depth 5)
                Save-MadeUpPackage -Path (Join-Path -Path $Path -ChildPath "$id.1.0.0.nupkg") -Id $id -Commit $sha -Need '[1.0.0]' -Sbom $text
                $folder = New-Item -ItemType Directory -Path (Join-Path -Path $Path -ChildPath "$id/obj")
                @{ targets = @{ 'net11.0' = $id -ceq $names[1] ? $library + $core : $library } } | ConvertTo-Json -Depth 5 |
                    Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'project.assets.json')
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
            $github.Download = { param([string]$Folder) Copy-Item -Path "$made/*" -Destination $Folder }.GetNewClosure()
            $github.Answers = $answers

            $global:LASTEXITCODE = 0
            $output = @(& (Join-Path -Path $build -ChildPath 'Save-ReleasePackage.ps1') -Sha $sha -Version 1.0.0 -Path $target) -join "`n"
            $exitCode = $LASTEXITCODE
        }
        catch { $output = $_.Exception.Message; $exitCode = 1 }
        finally { $env:GITHUB_RUN_ID = $previousRun }

        $exitCode | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : "the feed $($package.Feed)") | Should-Be $true -Because $output
    }

    # Change starts from the correct SBOM of the AspNetCore package, and a text in $package takes its place.
    It 'a package whose SBOM <Name>' -ForEach @(
        @{ Name = 'is correct passes'; Problem = ''; Change = {} }
        @{ Name = 'is missing is refused'; Problem = 'holds no sbom.cdx.json'; Change = { $package.Text = '' } }
        @{ Name = 'is not JSON is refused'; Problem = 'is not CycloneDX JSON'; Change = { $package.Text = 'text' } }
        @{ Name = 'has another format is refused'; Problem = 'is not CycloneDX JSON'; Change = { $sbom.bomFormat = 'SPDX' } }
        @{ Name = 'is about another package is refused'; Problem = "is about 'pkg:nuget/Other.Package@1.0.0' and not"
            Change = { $sbom.metadata.component = Get-MadeUpComponent -Ref 'self' -Name 'Other.Package' -Version '1.0.0' }
        }
        @{ Name = 'is about another version is refused'; Problem = "AspNetCore@0.9.0' and not"; Change = { $sbom.metadata.component = Get-MadeUpComponent -Ref 'self' -Name $names[1] -Version '0.9.0' } }
        @{ Name = 'is about the core package and lists this one is refused'; Problem = "is about 'pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0' and not"
            Change = { $self = $sbom.metadata.component; $sbom.metadata.component = $sbom.components[0]; $sbom.components[0] = $self }
        }
        @{ Name = 'lists nothing is refused'; Problem = "does not say 'pkg:nuget/Some.Library@2.0.0'."
            Change = { $sbom.components = @(); $sbom.dependencies = @(@{ ref = 'self'; dependsOn = @() }) }
        }
        @{ Name = 'has neither components nor a graph is refused'; Problem = "does not say 'pkg:nuget/Some.Library@2.0.0'."
            Change = { $sbom.Remove('components'); $sbom.Remove('dependencies') }
        }
        @{ Name = 'leaves out a direct dependency is refused'; Problem = "AspNetCore@1.0.0 needs nothing', and that is not expected"
            Change = { $sbom.dependencies[0].dependsOn = @() }
        }
        @{ Name = 'has a direct dependency too many is refused'
            Problem = "AspNetCore@1.0.0 needs pkg:nuget/Some.Library@2.0.0, pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.0', and that is not expected"
            Change = { $sbom.dependencies[0].dependsOn = @('core', 'library') }
        }
        @{ Name = 'has another version of a direct dependency is refused'; Problem = "says 'pkg:nuget/ValhallaTech.Security.IdentityModel@1.0.1', and"
            Change = { $sbom.components[0] = Get-MadeUpComponent -Ref 'core' -Name $names[0] -Version '1.0.1' }
        }
        @{ Name = 'does not list a direct dependency is refused'; Problem = "needs the unlisted 'core'"; Change = { $sbom.components = @($sbom.components[1]) } }
        @{ Name = 'does not list a dependency of a dependency is refused'; Problem = "needs the unlisted 'library'"
            Change = { $sbom.components = @($sbom.components[0]) }
        }
        @{ Name = 'does not say what a component needs is refused'; Problem = "does not say 'pkg:nuget/Some.Library@2.0.0 needs nothing'."
            Change = { $sbom.dependencies = @($sbom.dependencies[0, 1]) }
        }
        @{ Name = 'has a component without a version is refused'; Problem = 'gives pkg:nuget/Some.Library@ the package URL'
            Change = { $sbom.components[1].Remove('version') }
        }

        @{ Name = 'has another version of a dependency of a dependency is refused'; Problem = "says 'pkg:nuget/Some.Library@2.0.1', and"
            Change = { $sbom.components[1] = Get-MadeUpComponent -Ref 'library' -Name 'Some.Library' -Version '2.0.1' }
        }
        @{ Name = 'has neither a dependency of a dependency nor its place in the graph is refused'; Problem = "does not say 'pkg:nuget/Some.Library@2.0.0'."
            Change = { $sbom.components = @($sbom.components[0]); $sbom.dependencies = @($sbom.dependencies[0], @{ ref = 'core'; dependsOn = @() }) }
        }
        @{ Name = 'does not say that a component needs another one is refused'; Problem = "IdentityModel@1.0.0 needs nothing', and that is not expected"
            Change = { $sbom.dependencies[1].dependsOn = @() }
        }
        @{ Name = 'gives a component the package URL of another one is refused'; Problem = "Some.Library@2.0.0 the package URL 'pkg:nuget/Other.Library@2.0.0'"
            Change = { $sbom.components[1].purl = 'pkg:nuget/Other.Library@2.0.0' }
        }
        @{ Name = 'gives its own package no package URL is refused'; Problem = "is about '' and not"; Change = { $sbom.metadata.component.Remove('purl') } }
        @{ Name = 'gives the components no package URLs is refused'; Problem = "Some.Library@2.0.0 the package URL ''"
            Change = { $sbom.components | ForEach-Object { $_.Remove('purl') } }
        }
        @{ Name = 'has an invisible character in a name is refused'; Problem = "the package URL 'pkg:nuget/Some.Library@2.0.0'"
            Change = { $sbom.components[1].name = "Some.Library`u{200B}" }
        }
        @{ Name = 'has a component that nothing needs is refused'; Problem = "says 'pkg:nuget/Other.Library@1.0.0', and that is not expected"
            Change = { $sbom.components += Get-MadeUpComponent -Ref 'other' -Name 'Other.Library' -Version '1.0.0' }
        }
        @{ Name = 'has a component inside another one is refused'; Problem = 'lists components inside pkg:nuget/Some.Library@2.0.0'
            Change = { $sbom.components[1].components = @(Get-MadeUpComponent -Ref 'other' -Name 'Other.Library' -Version '1.0.0') }
        }
        @{ Name = 'lists a component twice is refused'; Problem = "says 'pkg:nuget/Some.Library@2.0.0', and that is not expected"
            Change = { $sbom.components += Get-MadeUpComponent -Ref 'other' -Name 'Some.Library' -Version '2.0.0' }
        }
        @{ Name = 'has two components with one bom-ref is refused'; Problem = "has the bom-ref 'library' twice"
            Change = { $sbom.components += Get-MadeUpComponent -Ref 'library' -Name 'Other.Library' -Version '1.0.0' }
        }
        @{ Name = 'says what an unlisted component needs is refused'; Problem = "says 'the unlisted 'other' needs nothing', and"
            Change = { $sbom.dependencies += @{ ref = 'other'; dependsOn = @() } }
        }
    ) {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $sbom = Get-MadeUpSbom -Id $names[1]
        $package = @{ Text = $null }
        . $Change
        $text = $package.Text ?? ($sbom | ConvertTo-Json -Depth 6)
        Save-MadeUpRelease -Path $folder -Sbom $text

        $output = @(& (Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $folder -Sha $sha -SourcePath $folder) -join "`n"

        $LASTEXITCODE | Should-Be ($Problem ? 1 : 0) -Because $output
        $output.Contains($Problem ? $Problem : 'PASS') | Should-Be $true -Because $output
    }

    It 'without a restored project there is nothing to compare an SBOM with, and that is refused' {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        Save-MadeUpRelease -Path $folder
        Remove-Item -LiteralPath (Join-Path -Path $folder -ChildPath "$($names[1])/obj/project.assets.json")

        $output = @(& (Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1') -PackagePath $folder -Sha $sha -SourcePath $folder) -join "`n"

        $LASTEXITCODE | Should-Be 1 -Because $output
        $output.Contains('Run dotnet restore first.') | Should-Be $true -Because $output
    }

    It 'the comparison is left out only for a caller that says that CI did it, and an SBOM <Name>' -ForEach @(
        @{ Name = 'that is correct passes'; Problem = 'did not compare their SBOMs'; Change = {} }
        @{ Name = 'with another direct dependency is refused'; Problem = "does not say 'pkg:nuget/"; Change = { $sbom.dependencies[0].dependsOn = @('library') } }
    ) {
        $folder = (New-Item -ItemType Directory -Path (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n')))).FullName
        $sbom = Get-MadeUpSbom -Id $names[1]
        . $Change
        Save-MadeUpRelease -Path $folder -Sbom ($sbom | ConvertTo-Json -Depth 6)
        $script = Join-Path -Path $build -ChildPath 'Test-ReleasePackage.ps1'

        { & $script -PackagePath $folder -Sha $sha } | Should-Throw -ExceptionMessage 'Give either SourcePath or ComparedInCi.'
        $output = @(& $script -PackagePath $folder -Sha $sha -ComparedInCi) -join "`n"

        $LASTEXITCODE | Should-Be ($Name -like '*passes' ? 0 : 1) -Because $output
        $output.Contains($Problem) | Should-Be $true -Because $output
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
        $void = @()
        $reports = @()
        for ($number = 1; $number -le $Attempts.Count; $number++) {
            $attempt = $Attempts[$number - 1]
            $answers["9/attempts/$number"] = "{`"run_started_at`":`"$($attempt.StartedAt)`"}"
            $answers["9/attempts/$number/jobs"] = foreach ($system in 'windows', 'linux') {
                $state = $attempt[$system]
                $report = "speed-$system-$number"
                if ($state -eq 'void') { $void += $report }
                if ($state -in 'good', 'void', 'expired') {
                    $reports += @{ name = $report; expired = $state -eq 'expired'; expires_at = '2027-04-01T00:00:00Z' } | ConvertTo-Json -Compress
                }
                @{
                    name = "speed-$system"; runner_id = 5; conclusion = $state -eq 'none' ? 'failure' : 'success'
                    completed_at = $state -eq 'copy' ? '2026-01-01T10:30:00Z' : '2028-01-01T00:00:00Z'
                } | ConvertTo-Json -Compress
            }
        }
        $answers['9/artifacts'] = $reports
        $github.Answers = $answers
        $github.Download = {
            param([string]$Folder, [string]$Name)
            $system = ($Name -split '-')[1]
            $ratio = $Name -in $void ? '1.50' : '1.00'
            Set-Content -LiteralPath (Join-Path -Path $Folder -ChildPath "speed-$system.csv") -Value 'operation,controlRatio', "$Name,$ratio", 'no control,'
        }.GetNewClosure()
        $target = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))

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
