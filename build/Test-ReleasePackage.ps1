#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless a folder holds the two packages of one release, made from one commit, each with its SBOM.

.DESCRIPTION
Reads the details inside each package. The folder must hold exactly the core package and the AspNetCore package, both
with the same version and both made from the given commit. The AspNetCore package must need exactly that version of the
core package, because it uses internal members of it.

Each package must also hold its SBOM, sbom.cdx.json. With SourcePath, that must be, byte for byte, the file that
New-Sbom.ps1 writes for the restored project now. That file is then compared with the packages and versions that
dotnet package list gives, which is NuGet's own reading of the restore, and with the direct dependencies that the
package states.

Exits 0 when everything matches, and 1 when anything does not.

.PARAMETER PackagePath
The folder that holds the packages.

.PARAMETER Sha
The full hash of the commit that the packages must come from.

.PARAMETER Version
The version that both must have. Without it, any version that they share is right.

.PARAMETER SourcePath
The folder that holds the project of each package, after dotnet restore. The SBOMs are compared with these projects.

.PARAMETER ComparedInCi
Only checks that each SBOM is there and not empty, for packages that CI already compared. One of SourcePath and
ComparedInCi has to be given, so that no caller leaves the comparison out without saying so.

.EXAMPLE
./build/Test-ReleasePackage.ps1 -PackagePath artifacts/packages -Sha (git rev-parse HEAD) -SourcePath src
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$PackagePath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Sha,

    [ValidateNotNullOrEmpty()]
    [string]$Version,

    [ValidateNotNullOrEmpty()]
    [string]$SourcePath,

    [switch]$ComparedInCi
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
# A command that fails stops this script.
$PSNativeCommandUseErrorActionPreference = $true

if ([bool]$SourcePath -eq $ComparedInCi) { throw 'Give either SourcePath or ComparedInCi.' }

$core = 'ValhallaTech.Security.IdentityModel'

function Get-PackageDetail {
    <#
    .SYNOPSIS
    Reads the ID, the version, the commit and the dependencies that a package states, and the bytes of its SBOM.
    .DESCRIPTION
    The bytes come as Base64, so that two files can be compared as texts. The text is empty when the package does not
    hold exactly one file with that name, in any letter case.
    .PARAMETER Path
    The full path of the package file.
    .EXAMPLE
    Get-PackageDetail -Path /work/artifacts/packages/My.Package.1.0.0.nupkg
    #>
    param([Parameter(Mandatory)][string]$Path)

    $document = [Xml.XmlDocument]::new()
    $bytes = [IO.MemoryStream]::new()
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $stream = ($archive.Entries | Where-Object { $_.FullName -like '*.nuspec' } | Select-Object -First 1).Open()
        try { $document.Load($stream) } finally { $stream.Dispose() }

        $entries = @($archive.Entries | Where-Object { $_.FullName -ieq 'sbom.cdx.json' })
        if ($entries.Count -eq 1 -and $entries[0].FullName -ceq 'sbom.cdx.json') {
            $stream = $entries[0].Open()
            try { $stream.CopyTo($bytes) } finally { $stream.Dispose() }
        }
    }
    finally {
        $archive.Dispose()
    }

    # Asked by local name, because the namespace of the file changes with the features that a package uses.
    $read = { param([string]$XPath) $node = $document.SelectSingleNode($XPath); $node ? $node.Value ?? $node.InnerText : '' }
    [pscustomobject]@{
        Id           = & $read '/*/*[local-name()="metadata"]/*[local-name()="id"]'
        Version      = & $read '/*/*[local-name()="metadata"]/*[local-name()="version"]'
        Commit       = & $read '/*/*[local-name()="metadata"]/*[local-name()="repository"]/@commit'
        Dependencies = @($document.SelectNodes('//*[local-name()="dependency"]') | ForEach-Object {
                [pscustomobject]@{ Id = $_.GetAttribute('id'); Version = $_.GetAttribute('version') }
            })
        Sbom         = [Convert]::ToBase64String($bytes.ToArray())
    }
}

function Get-SbomProblem {
    <#
    .SYNOPSIS
    Says how the SBOM in a package differs from the one that New-Sbom.ps1 writes, and how that one differs from NuGet.
    .PARAMETER Package
    What Get-PackageDetail read from the package.
    .PARAMETER SourcePath
    The folder that holds the restored projects.
    .PARAMETER SbomPath
    The folder that holds what New-Sbom.ps1 wrote for them.
    .EXAMPLE
    Get-SbomProblem -Package (Get-PackageDetail -Path /work/My.Package.1.0.0.nupkg) -SourcePath /work/src -SbomPath /work/sbom
    #>
    param([Parameter(Mandatory)][pscustomobject]$Package, [Parameter(Mandatory)][string]$SourcePath, [Parameter(Mandatory)][string]$SbomPath)

    $file = Join-Path -Path $SbomPath -ChildPath "$($Package.Id).cdx.json"
    if (-not (Test-Path -LiteralPath $file)) { return "New-Sbom.ps1 writes no SBOM for $($Package.Id)." }
    if ($Package.Sbom -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))) {
        "The SBOM in $($Package.Id) is not the file that New-Sbom.ps1 writes."
    }

    $sbom = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -AsHashtable
    $subject = $sbom['metadata']['component']['purl']
    $written = @(
        "is about $subject"
        $sbom['components'] | ForEach-Object { "lists pkg:nuget/$($_['name'])@$($_['version'])" }
        $sbom['dependencies'] | Where-Object { $_['ref'] -ceq $subject } | ForEach-Object { $_['dependsOn'] } | ForEach-Object { "needs $_" }
    )

    $project = Join-Path -Path $SourcePath -ChildPath "$($Package.Id)/$($Package.Id).csproj"
    $list = & dotnet package list --project $project --include-transitive --no-restore --format json | ConvertFrom-Json -AsHashtable
    $expected = @(
        "is about pkg:nuget/$($Package.Id)@$($Package.Version)"
        foreach ($framework in $list['projects'] | ForEach-Object { $_['frameworks'] }) {
            foreach ($item in @($framework['topLevelPackages']) + @($framework['transitivePackages'])) {
                if ($item) { "lists pkg:nuget/$($item['id'])@$($item['resolvedVersion'])" }
            }
        }
        # The other package is a project here, and dotnet lists only packages.
        if ($Package.Id -cne $core) { "lists pkg:nuget/$core@$($Package.Version)" }
        # An exact version stands in brackets in a package.
        $Package.Dependencies | ForEach-Object { "needs pkg:nuget/$($_.Id)@$($_.Version.Trim('[', ']'))" }
    )
    foreach ($line in Compare-Object -ReferenceObject $expected -DifferenceObject $written -CaseSensitive) {
        $line.SideIndicator -eq '=>' ? "New-Sbom.ps1 writes that $($Package.Id) $($line.InputObject), and NuGet does not say so." :
        "New-Sbom.ps1 does not write that $($Package.Id) $($line.InputObject), and NuGet says so."
    }
}

$packages = @(Get-ChildItem -LiteralPath $PackagePath -File -Filter '*.nupkg' | ForEach-Object { Get-PackageDetail -Path $_.FullName })

$failures = @(
    $ids = @($packages | ForEach-Object { $_.Id } | Sort-Object) -join ', '
    if ($ids -cne "$core, $core.AspNetCore") { "The folder holds the packages '$ids' and not $core and $core.AspNetCore." }

    $versions = @($packages | ForEach-Object { $_.Version } | Sort-Object -Unique) -join ', '
    if ($versions.Contains(',') -or ($Version -and $versions -cne $Version)) {
        "The packages have the version '$versions' and not $($Version ? $Version : 'one that they share')."
    }

    foreach ($package in $packages) {
        if ($package.Commit -cne $Sha) { "$($package.Id) comes from the commit '$($package.Commit)' and not $Sha." }
        if (-not $package.Sbom) { "$($package.Id) holds no sbom.cdx.json, or an empty one, or more than one." }
    }
    foreach ($package in $packages | Where-Object { $_.Id -ceq "$core.AspNetCore" }) {
        $needed = @($package.Dependencies | Where-Object { $_.Id -ceq $core } | ForEach-Object { $_.Version }) -join ', '
        if ($needed -cne "[$($package.Version)]") { "$($package.Id) needs $core '$needed' and not exactly [$($package.Version)]." }
    }

    if ($SourcePath) {
        $folder = [IO.Directory]::CreateTempSubdirectory('sbom').FullName
        try {
            & (Join-Path -Path $PSScriptRoot -ChildPath 'New-Sbom.ps1') -SourcePath $SourcePath -OutputPath $folder
            foreach ($package in $packages) { Get-SbomProblem -Package $package -SourcePath $SourcePath -SbomPath $folder }
        }
        finally {
            Remove-Item -LiteralPath $folder -Recurse
        }
    }
)

if ($failures.Count -eq 0) {
    $compared = $ComparedInCi ? 'This run did not compare their SBOMs with NuGet, because CI did.' : 'Their SBOMs list what NuGet resolved.'
    Write-Output "PASS   Both packages have the version $versions and come from $Sha. $compared"
}
$failures | ForEach-Object { Write-Output "FAIL   $_" }
exit ($failures.Count -gt 0 ? 1 : 0)
