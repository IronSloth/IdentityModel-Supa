#Requires -Version 7.6

<#
.SYNOPSIS
Writes the SBOM of each package: a CycloneDX JSON file that lists what the package brings in.

.DESCRIPTION
Writes <package ID>.cdx.json for both packages, from what NuGet resolved for their projects. Packing puts each file into
its package as sbom.cdx.json, so this runs after dotnet restore and before dotnet pack. build/Test-ReleasePackage.ps1
runs it again and compares.

No other tool takes part, and a file holds only the fields that are named below. It has no time and no serial number,
and everything is sorted by its characters, so the same restore gives the same bytes on every system.

Throws when a project is not restored, or when its restore holds something that this script cannot list.

.PARAMETER SourcePath
The folder that holds a folder for each project, named after its package.

.PARAMETER OutputPath
The folder that gets the files.

.EXAMPLE
./build/New-Sbom.ps1
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$SourcePath = (Join-Path -Path $PSScriptRoot -ChildPath '../src'),

    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = (Join-Path -Path $PSScriptRoot -ChildPath '../artifacts/sbom')
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Get-PackageHash {
    <#
    .SYNOPSIS
    Gives the SHA-512 of a package file that NuGet restored, and nothing for a project.
    .DESCRIPTION
    The hash in project.assets.json leaves out the signature of the package, so it is not the hash of the file that
    people download. This one is.
    .PARAMETER Assets
    The content of project.assets.json.
    .PARAMETER Key
    The name and the version of the package, with a slash between them.
    .EXAMPLE
    Get-PackageHash -Assets $assets -Key 'Some.Library/2.0.0'
    #>
    param([Parameter(Mandatory)][Collections.IDictionary]$Assets, [Parameter(Mandatory)][string]$Key)

    $library = $Assets['libraries'][$Key]
    if ($library['type'] -ceq 'project') { return }

    $name = "$($library['files'] -like '*.nupkg.sha512')" -replace '\.sha512$'
    $file = $Assets['packageFolders'].Keys |
        ForEach-Object { Join-Path -Path $_ -ChildPath $library['path'] -AdditionalChildPath $name } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $file) { throw "NuGet's folders do not hold the package file of $Key." }
    (Get-FileHash -LiteralPath $file -Algorithm SHA512).Hash
}

$folder = (New-Item -ItemType Directory -Path $OutputPath -Force).FullName
foreach ($id in 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore') {
    $path = Join-Path -Path $SourcePath -ChildPath "$id/obj/project.assets.json"
    if (-not (Test-Path -LiteralPath $path)) { throw "There is no $path. Run dotnet restore first." }
    $assets = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
    if ($assets['targets'].Count -ne 1) { throw "$id has more than one target framework, and this script lists only one." }
    $target = @($assets['targets'].Values)[0]

    # What a package needs is only a name here. NuGet takes no notice of its letter case, and neither does this table.
    $purls = @{}
    foreach ($key in $target.Keys) { $purls[($key -split '/')[0]] = "pkg:nuget/$($key.Replace('/', '@'))" }

    $components = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    $dependencies = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    $self = "$id/$($assets['project']['version'])"
    foreach ($key in @($self) + @($target.Keys)) {
        $name, $version = $key -split '/'
        $purl = "pkg:nuget/$name@$version"
        $component = [ordered]@{ type = 'library'; 'bom-ref' = $purl; name = $name; version = $version; purl = $purl }

        if ($key -ceq $self) {
            $subject = $component
            $direct = @($assets['project']['frameworks']?.Values)[0]?['dependencies']
            foreach ($need in ${direct}?.Keys) {
                if ($direct[$need]['suppressParent'] -ceq 'All') { throw "$need is only for the build, and this script cannot list it yet." }
            }
            # Each entry is a name and the versions that would do.
            $needs = @($assets['projectFileDependencyGroups'].Values)[0] | ForEach-Object { ($_ -split ' ')[0] }
        }
        else {
            $hash = Get-PackageHash -Assets $assets -Key $key
            if ($hash) { $component['hashes'] = @([ordered]@{ alg = 'SHA-512'; content = $hash }) }
            $components.Add($purl, $component)
            $needs = $target[$key]['dependencies']?.Keys
        }

        $dependsOn = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
        foreach ($need in $needs) {
            if (-not $purls[$need]) { throw "$key needs $need, and NuGet resolved no version of it." }
            [void]$dependsOn.Add($purls[$need])
        }
        $dependencies.Add($purl, [ordered]@{ ref = $purl; dependsOn = @($dependsOn) })
    }

    $sbom = [ordered]@{
        bomFormat    = 'CycloneDX'
        # The newest version, and Trivy, Grype, OSV-Scanner and Dependency-Track all read it (looked up in December 2026).
        specVersion  = '1.7'
        version      = 1
        metadata     = [ordered]@{ component = $subject }
        components   = @($components.Values)
        dependencies = @($dependencies.Values)
    }
    # PowerShell ends lines as the system does, and the file must not. It is UTF-8 without a byte order mark.
    $text = ($sbom | ConvertTo-Json -Depth 5).ReplaceLineEndings("`n") + "`n"
    [IO.File]::WriteAllText((Join-Path -Path $folder -ChildPath "$id.cdx.json"), $text)
}
