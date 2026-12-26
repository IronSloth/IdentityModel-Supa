#Requires -Version 7.6

<#
.SYNOPSIS
Gives Compare-PublishedPackage, which says whether the feed has the package that CI built.

.DESCRIPTION
Dot-source this file, then call the function. Save-ReleasePackage.ps1 uses it before the packages are published, and
Test-PublishedPackage.ps1 uses it after that, so both decide in the same way. It also gives Test-PackageFile, which
Test-NuGetOrgPackage.ps1 uses for the packages on nuget.org.

It needs gh, with a login that can read packages.

.EXAMPLE
. ./build/Compare-PublishedPackage.ps1
Compare-PublishedPackage -Package (Get-Item artifacts/release/Some.Package.1.0.0.nupkg) -Version 1.0.0
#>

function Save-PublishedPackage {
    <#
    .SYNOPSIS
    Downloads a package from the feed, and says whether the feed has it.
    .PARAMETER Id
    The name of the package.
    .PARAMETER Version
    The version of the package.
    .PARAMETER Destination
    The file to write. When the feed does not have the package, its content means nothing.
    .EXAMPLE
    Save-PublishedPackage -Id 'Some.Package' -Version 1.0.0 -Destination some.nupkg
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Destination
    )

    $token = & gh auth token
    if ($LASTEXITCODE -ne 0) { throw 'gh has no login for the feed.' }
    $login = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("IronSloth:$token"))
    $request = @{ Headers = @{ Authorization = "Basic $login" }; TimeoutSec = 60; MaximumRetryCount = 2; RetryIntervalSec = 5 }

    $index = (Invoke-WebRequest -Uri 'https://nuget.pkg.github.com/IronSloth/index.json' @request).Content | ConvertFrom-Json
    $address = ($index.resources | Where-Object { $_.'@type' -eq 'PackageBaseAddress/3.0.0' }).'@id'.TrimEnd('/')
    $name = $Id.ToLowerInvariant()
    $address = "$address/$name/$Version/$name.$Version.nupkg"
    $status = [int](Invoke-WebRequest -Uri $address -OutFile $Destination -PassThru -SkipHttpErrorCheck @request).StatusCode
    if ($status -notin 200, 404) { throw "The feed cannot be read at ${address}: it answered $status." }
    $status -eq 200
}

function Test-PackageFile {
    <#
    .SYNOPSIS
    Says whether two packages hold the same files: as many, with the same paths and the same content.
    .DESCRIPTION
    Every path is compared character by character. A package that holds a path twice is never the same as another one.
    .PARAMETER Path
    The one package.
    .PARAMETER OtherPath
    The other package.
    .PARAMETER ExtraFile
    One file that the package at Path may hold in addition. Without it, no file may be extra.
    .EXAMPLE
    Test-PackageFile -Path one.nupkg -OtherPath other.nupkg
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OtherPath,
        [string]$ExtraFile
    )

    # A plain loop. A return in a loop whose output is assigned gives what the loop gave before, and then its own value.
    $contents = [Collections.Generic.List[object]]::new()
    foreach ($package in $Path, $OtherPath) {
        $hashes = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
        $archive = [IO.Compression.ZipFile]::OpenRead($package)
        try {
            foreach ($entry in $archive.Entries) {
                $stream = $entry.Open()
                try { $hash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($stream)) }
                finally { $stream.Dispose() }
                if (-not $hashes.TryAdd($entry.FullName, $hash)) { return $false }
            }
        }
        finally { $archive.Dispose() }
        $contents.Add($hashes)
    }

    $one, $other = $contents
    if ($ExtraFile) { $null = $one.Remove($ExtraFile) }
    if ($one.Count -ne $other.Count) { return $false }
    foreach ($file in $one.GetEnumerator()) {
        $hash = ''
        if (-not $other.TryGetValue($file.Key, [ref]$hash)) { return $false }
        if (-not [string]::Equals($file.Value, $hash, 'Ordinal')) { return $false }
    }
    $true
}

function Compare-PublishedPackage {
    <#
    .SYNOPSIS
    Compares a package that CI built with the one that the feed has under the same name and version.
    .DESCRIPTION
    The package on the feed is the same when its bytes are, or when it holds exactly the same files. The second is there
    because GitHub does not promise to keep the archive around the files as it was.

    Gives the Id, whether the feed has the package (IsThere), whether it is the same (IsSame), and what showed that
    (Match).
    .PARAMETER Package
    The file of the package that CI built, named <id>.<version>.nupkg.
    .PARAMETER Version
    The version of the package.
    .EXAMPLE
    Compare-PublishedPackage -Package (Get-Item Some.Package.1.0.0.nupkg) -Version 1.0.0
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][IO.FileInfo]$Package,
        [Parameter(Mandatory)][string]$Version
    )

    $id = $Package.Name.Substring(0, $Package.Name.Length - ".$Version.nupkg".Length)
    $copy = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "published-$([guid]::NewGuid().ToString('n')).nupkg"
    $match = ''
    try {
        $isThere = Save-PublishedPackage -Id $id -Version $Version -Destination $copy
        if ($isThere) {
            $hashes = @($copy, $Package.FullName | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })
            if ($hashes[0] -ceq $hashes[1]) { $match = 'byte for byte' }
            elseif (Test-PackageFile -Path $copy -OtherPath $Package.FullName) { $match = 'file by file, in another archive' }
        }
    }
    finally { Remove-Item -LiteralPath $copy -Force -ErrorAction Ignore }

    [pscustomobject]@{ Id = $id; IsThere = $isThere; IsSame = $match -ne ''; Match = $match }
}
