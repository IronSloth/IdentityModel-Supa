#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless a folder holds the two packages of one release, made from one commit, each with its SBOM.

.DESCRIPTION
Reads the details inside each package. The folder must hold exactly the core package and the AspNetCore package, both
with the same version and both made from the given commit. The AspNetCore package must need exactly that version of the
core package, because it uses internal members of it.

Each package must also hold its SBOM, sbom.cdx.json, in the CycloneDX format. The SBOM must be about that package and
that version, its direct dependencies must be the ones that the package itself states, and the package URL of every
component must fit its name and version.

With SourcePath, the components, their versions and what each of them needs must also be exactly what NuGet resolved.
Only the package URLs and the dependency graph are compared. Hashes, licenses and descriptions are not checked.

Exits 0 when everything matches, and 1 when anything does not.

.PARAMETER PackagePath
The folder that holds the packages.

.PARAMETER Sha
The full hash of the commit that the packages must come from.

.PARAMETER Version
The version that both must have. Without it, any version that they share is right.

.PARAMETER SourcePath
The folder that holds the project of each package, after dotnet restore. What NuGet resolved is read from there.

.PARAMETER ComparedInCi
Leaves out the comparison with NuGet, for packages that CI already compared. One of SourcePath and ComparedInCi has to
be given, so that no caller leaves it out without saying so.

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

if ([bool]$SourcePath -eq $ComparedInCi) { throw 'Give either SourcePath or ComparedInCi.' }

function Get-PackageDetail {
    <#
    .SYNOPSIS
    Reads the ID, the version, the commit and the dependencies that a package states, and the text of its SBOM.
    .PARAMETER Path
    The full path of the package file.
    .EXAMPLE
    Get-PackageDetail -Path /work/artifacts/packages/My.Package.1.0.0.nupkg
    #>
    param([Parameter(Mandatory)][string]$Path)

    $document = [Xml.XmlDocument]::new()
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $stream = ($archive.Entries | Where-Object { $_.FullName -like '*.nuspec' } | Select-Object -First 1).Open()
        try { $document.Load($stream) } finally { $stream.Dispose() }

        $sbom = ''
        $entry = $archive.Entries | Where-Object { $_.FullName -ceq 'sbom.cdx.json' } | Select-Object -First 1
        if ($entry) {
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $sbom = $reader.ReadToEnd() } finally { $reader.Dispose() }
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
        Sbom         = $sbom
    }
}

function Get-SbomProblem {
    <#
    .SYNOPSIS
    Says what is wrong with the SBOM in a package, and nothing when no check fails.
    .PARAMETER Package
    What Get-PackageDetail read from the package.
    .PARAMETER SourcePath
    The folder that holds the restored projects. Without it, nothing is compared with NuGet.
    .EXAMPLE
    Get-SbomProblem -Package (Get-PackageDetail -Path /work/artifacts/packages/My.Package.1.0.0.nupkg) -SourcePath /work/src
    #>
    param([Parameter(Mandatory)][pscustomobject]$Package, [string]$SourcePath)

    $label = "The SBOM of $($Package.Id)"
    if (-not $Package.Sbom) { return "$($Package.Id) holds no sbom.cdx.json." }
    try { $sbom = $Package.Sbom | ConvertFrom-Json -AsHashtable } catch { $sbom = $null }
    if ($sbom -isnot [Collections.IDictionary] -or $sbom['bomFormat'] -cne 'CycloneDX') { return "$label is not CycloneDX JSON." }

    # Texts are compared by their characters here, because -ceq takes no notice of invisible ones.
    $self = "pkg:nuget/$($Package.Id)@$($Package.Version)"
    $subject = $sbom['metadata']?['component'] ?? @{}
    if (-not [string]::Equals($subject['purl'], $self, 'Ordinal')) { "$label is about '$($subject['purl'])' and not $self." }

    $purls = [Collections.Generic.Dictionary[string, string]]::new()
    foreach ($component in @($subject) + @($sbom['components'] ?? @())) {
        $purl = "pkg:nuget/$($component['name'])@$($component['version'])"
        if (-not [string]::Equals($component['purl'], $purl, 'Ordinal')) { "$label gives $purl the package URL '$($component['purl'])'." }
        if (-not $purls.TryAdd("$($component['bom-ref'])", $purl)) { "$label has the bom-ref '$($component['bom-ref'])' twice." }
        if ($component['components']) { "$label lists components inside $purl." }
    }

    # What a package needs, as one line. The SBOM has to say each expected line once, and no other.
    $say = { param([string]$Purl, [string[]]$Needed) "$Purl needs $($Needed ? ($Needed | Sort-Object) -join ', ' : 'nothing')" }
    $stated = @(foreach ($entry in $sbom['dependencies']) {
            $needed = foreach ($ref in $entry['dependsOn']) { $purls["$ref"] ?? "the unlisted '$ref'" }
            & $say ($purls["$($entry['ref'])"] ?? "the unlisted '$($entry['ref'])'") $needed
        })

    $expected = [Collections.Generic.HashSet[string]]::new()
    # An exact version stands in brackets in a package.
    [void]$expected.Add((& $say $self @($Package.Dependencies | ForEach-Object { "pkg:nuget/$($_.Id)@$($_.Version.Trim('[', ']'))" })))
    if ($SourcePath) {
        $assets = Join-Path -Path $SourcePath -ChildPath "$($Package.Id)/obj/project.assets.json"
        if (-not (Test-Path -LiteralPath $assets)) { return "There is no $assets to compare the SBOM with. Run dotnet restore first." }

        $stated += @($purls.Values)
        [void]$expected.Add($self)
        foreach ($target in (Get-Content -LiteralPath $assets -Raw | ConvertFrom-Json -AsHashtable)['targets'].Values) {
            # Each key is a name and a version with a slash between them. A dependency has only its name here.
            $resolved = @{}
            foreach ($key in $target.Keys) { $resolved[($key -split '/')[0]] = "pkg:nuget/$($key.Replace('/', '@'))" }
            foreach ($key in $target.Keys) {
                $purl = "pkg:nuget/$($key.Replace('/', '@'))"
                [void]$expected.Add($purl)
                [void]$expected.Add((& $say $purl @(foreach ($name in $target[$key]['dependencies']?.Keys) { $resolved[$name] })))
            }
        }
    }
    else {
        $stated = @($stated | Where-Object { $_.StartsWith("$self needs ", 'Ordinal') })
    }

    foreach ($line in $stated) { if (-not $expected.Remove($line)) { "$label says '$line', and that is not expected." } }
    foreach ($line in $expected) { "$label does not say '$line'." }
}

$core = 'ValhallaTech.Security.IdentityModel'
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
        Get-SbomProblem -Package $package -SourcePath $SourcePath
    }
    foreach ($package in $packages | Where-Object { $_.Id -ceq "$core.AspNetCore" }) {
        $needed = @($package.Dependencies | Where-Object { $_.Id -ceq $core } | ForEach-Object { $_.Version }) -join ', '
        if ($needed -cne "[$($package.Version)]") { "$($package.Id) needs $core '$needed' and not exactly [$($package.Version)]." }
    }
)

if ($failures.Count -eq 0) {
    $compared = $ComparedInCi ? 'This run did not compare their SBOMs with NuGet, because CI did.' : 'Their SBOMs list what NuGet resolved.'
    Write-Output "PASS   Both packages have the version $versions and come from $Sha. $compared"
}
$failures | ForEach-Object { Write-Output "FAIL   $_" }
exit ($failures.Count -gt 0 ? 1 : 0)
