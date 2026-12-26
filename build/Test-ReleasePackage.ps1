#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless a folder holds the two packages of one release, made from one commit, each with a correct SBOM.

.DESCRIPTION
Reads the details inside each package. The folder must hold exactly the core package and the AspNetCore package, both
with the same version and both made from the given commit. The AspNetCore package must need exactly that version of the
core package, because it uses internal members of it.

Each package must also hold its SBOM, sbom.cdx.json, in the CycloneDX format. The SBOM must be about that package and
that version, and its direct dependencies must be the ones that the package itself states. Every component needs a
version and its own entry in the dependency graph, and the graph may name nothing else. So a list that is empty or that
lost a part does not pass.

Exits 0 when everything matches, and 1 when anything does not.

.PARAMETER PackagePath
The folder that holds the packages.

.PARAMETER Sha
The full hash of the commit that the packages must come from.

.PARAMETER Version
The version that both must have. Without it, any version that they share is right.

.EXAMPLE
./build/Test-ReleasePackage.ps1 -PackagePath artifacts/packages -Sha (git rev-parse HEAD)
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
    [string]$Version
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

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
    Says what is wrong with the SBOM in a package, and nothing when it is right.
    .PARAMETER Package
    What Get-PackageDetail read from the package.
    .EXAMPLE
    Get-SbomProblem -Package (Get-PackageDetail -Path /work/artifacts/packages/My.Package.1.0.0.nupkg)
    #>
    param([Parameter(Mandatory)][pscustomobject]$Package)

    if (-not $Package.Sbom) { return "$($Package.Id) holds no sbom.cdx.json." }
    try { $sbom = $Package.Sbom | ConvertFrom-Json -AsHashtable } catch { $sbom = $null }
    if ($sbom -isnot [Collections.IDictionary] -or $sbom['bomFormat'] -cne 'CycloneDX') { return "The SBOM of $($Package.Id) is not CycloneDX JSON." }

    $subject = $sbom['metadata']?['component'] ?? @{}
    $about = "$($subject['name']) $($subject['version'])"
    if ($about -cne "$($Package.Id) $($Package.Version)") { "The SBOM of $($Package.Id) is about '$about' and not $($Package.Id) $($Package.Version)." }

    $names = @{}
    foreach ($component in $sbom['components']) {
        if (-not $component['version']) { "The SBOM of $($Package.Id) has no version for $($component['name'])." }
        $names["$($component['bom-ref'])"] = "$($component['name']) $($component['version'])"
    }

    $graph = @{}
    foreach ($entry in $sbom['dependencies']) { $graph["$($entry['ref'])"] = $entry['dependsOn'] ?? @() }

    # In CycloneDX, a component without an entry in the graph is one whose own dependencies are unknown.
    $listed = @($names.Keys) + "$($subject['bom-ref'])"
    foreach ($ref in $listed | Where-Object { -not $graph.ContainsKey($_) }) { "The SBOM of $($Package.Id) does not say what '$ref' needs." }
    foreach ($ref in @($graph.Keys) + @($graph.Values | ForEach-Object { $_ }) | Where-Object { $_ -cnotin $listed } | Sort-Object -Unique) {
        "The SBOM of $($Package.Id) names '$ref' and does not list it."
    }

    # An exact version stands in brackets in a package.
    $needed = @($Package.Dependencies | ForEach-Object { "$($_.Id) $($_.Version.Trim('[', ']'))" } | Sort-Object) -join ', '
    $direct = @($graph["$($subject['bom-ref'])"] | ForEach-Object { $names["$_"] ?? $_ } | Sort-Object) -join ', '
    if ($direct -cne $needed) { "The SBOM of $($Package.Id) has the direct dependencies '$direct' and not '$needed'." }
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
        Get-SbomProblem -Package $package
    }
    foreach ($package in $packages | Where-Object { $_.Id -ceq "$core.AspNetCore" }) {
        $needed = @($package.Dependencies | Where-Object { $_.Id -ceq $core } | ForEach-Object { $_.Version }) -join ', '
        if ($needed -cne "[$($package.Version)]") { "$($package.Id) needs $core '$needed' and not exactly [$($package.Version)]." }
    }
)

if ($failures.Count -eq 0) { Write-Output "PASS   Both packages have the version $versions, come from $Sha and hold a correct SBOM." }
$failures | ForEach-Object { Write-Output "FAIL   $_" }
exit ($failures.Count -gt 0 ? 1 : 0)
