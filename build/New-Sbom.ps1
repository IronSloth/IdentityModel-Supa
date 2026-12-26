#Requires -Version 7.6

<#
.SYNOPSIS
Makes the SBOM of each package: a CycloneDX JSON file that lists what the package brings in.

.DESCRIPTION
Writes artifacts/sbom/<package ID>.cdx.json for both packages. Packing puts each file into its package as
sbom.cdx.json, so this runs before packing. build/Test-ReleasePackage.ps1 checks what the files say. The tool that
makes them is pinned in .config/dotnet-tools.json.

Throws when a command fails or a file is missing.

.EXAMPLE
./build/New-Sbom.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
# A command that fails stops this script.
$PSNativeCommandUseErrorActionPreference = $true

# dotnet looks for the pinned tool from the current folder.
Push-Location -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..')
try {
    & dotnet tool restore

    foreach ($id in 'ValhallaTech.Security.IdentityModel', 'ValhallaTech.Security.IdentityModel.AspNetCore') {
        $project = "src/$id/$id.csproj"
        $file = "artifacts/sbom/$id.cdx.json"
        # A file from an earlier run would hide that this run made none.
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }

        & dotnet restore $project
        $version = & dotnet msbuild $project -getProperty:Version

        $toolArguments = @(
            $project
            '--output', 'artifacts/sbom', '--filename', "$id.cdx.json", '--output-format', 'Json'
            '--set-name', $id, '--set-version', $version, '--set-type', 'Library', '--set-nuget-purl'
            # Without this, the list of the AspNetCore package leaves out the core package.
            '--include-project-references'
            '--disable-package-restore'
        )
        & dotnet tool run dotnet-CycloneDX -- @toolArguments

        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "The tool made no $file." }
    }
}
finally {
    Pop-Location
}
