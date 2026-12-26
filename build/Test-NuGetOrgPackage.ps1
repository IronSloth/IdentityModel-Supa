#Requires -Version 7.6

<#
.SYNOPSIS
Fails unless nuget.org has exactly the packages in a folder.

.DESCRIPTION
Runs after the packages were pushed to nuget.org. It downloads each package from there and compares it with the one in the
folder, file by file. nuget.org signs every package, which adds the file .signature.p7s. Only that file may be extra.

nuget.org checks a new package before it gives it to anybody, so this waits for it. An answer that cannot be read counts
as a package that is not there yet.

Exits 0 when nuget.org has the same packages, and 1 when it has another one or when one does not show up in time. It
needs no login.

.PARAMETER PackagePath
The folder that holds the packages that were pushed.

.PARAMETER Version
The version of the packages.

.PARAMETER WaitMinutes
How long to wait for packages that nuget.org does not give yet.

.EXAMPLE
./build/Test-NuGetOrgPackage.ps1 -PackagePath artifacts/nuget-org -Version 1.0.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$PackagePath,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')]
    [string]$Version,

    [ValidateRange(0, 60)]
    [int]$WaitMinutes = 45
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

. (Join-Path -Path $PSScriptRoot -ChildPath 'Compare-PublishedPackage.ps1')

function Get-NuGetOrgState {
    <#
    .SYNOPSIS
    Says whether nuget.org has a package: 'same', 'another', or why it could not be compared.
    .PARAMETER Package
    The file of the package that was pushed, named <id>.<version>.nupkg.
    .PARAMETER Version
    The version of the package.
    .EXAMPLE
    Get-NuGetOrgState -Package (Get-Item Some.Package.1.0.0.nupkg) -Version 1.0.0
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][IO.FileInfo]$Package,
        [Parameter(Mandatory)][string]$Version
    )

    $name = $Package.Name.ToLowerInvariant()
    $id = $name.Substring(0, $name.Length - ".$Version.nupkg".Length)
    $copy = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "nuget-org-$([guid]::NewGuid().ToString('n')).nupkg"
    $request = @{ OutFile = $copy; PassThru = $true; SkipHttpErrorCheck = $true; TimeoutSec = 60 }
    try {
        $status = [int](Invoke-WebRequest -Uri "https://api.nuget.org/v3-flatcontainer/$id/$Version/$name" @request).StatusCode
        if ($status -ne 200) { return "it answered $status" }
        (Test-PackageFile -Path $copy -OtherPath $Package.FullName -ExtraFile '.signature.p7s') ? 'same' : 'another'
    }
    catch { "it could not be read: $($_.Exception.Message)" }
    finally { Remove-Item -LiteralPath $copy -Force -ErrorAction Ignore }
}

$packages = @(Get-ChildItem -LiteralPath $PackagePath -File -Filter '*.nupkg')
if ($packages.Count -eq 0) { throw "'$PackagePath' holds no packages." }

$deadline = [datetime]::UtcNow.AddMinutes($WaitMinutes)
$states = [ordered]@{}
$missing = $packages
while ($true) {
    foreach ($package in $missing) { $states[$package.Name] = Get-NuGetOrgState -Package $package -Version $Version }
    $missing = @($packages | Where-Object { $states[$_.Name] -cnotin 'same', 'another' })
    if ($missing.Count -eq 0 -or [datetime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Seconds 30
}

foreach ($name in $states.Keys) {
    $state = $states[$name]
    if ($state -ceq 'same') { Write-Output "PASS   nuget.org has the same $name." }
    elseif ($state -ceq 'another') {
        Write-Output "FAIL   nuget.org has another $name than the one that CI built. The owner has to look at nuget.org."
    }
    else {
        Write-Output ("FAIL   nuget.org does not give $name after $WaitMinutes minutes ($state). " +
            'Look at the package on nuget.org, and run the failed jobs of this run again.')
    }
}
exit (@($states.Values | Where-Object { $_ -cne 'same' }).Count -gt 0 ? 1 : 0)
