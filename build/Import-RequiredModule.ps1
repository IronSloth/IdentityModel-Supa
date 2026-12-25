#Requires -Version 7.6

<#
.SYNOPSIS
Gives Import-RequiredModule, which installs a pinned module when it is missing and imports it.

.DESCRIPTION
The house pattern for loading a module that does not ship with PowerShell. Dot-source this file, then call
Import-RequiredModule. The other functions are its helpers.

.EXAMPLE
. ./build/Import-RequiredModule.ps1
Import-RequiredModule -ModuleName 'Pester' -RequiredVersion '6.3.0'
#>

function Get-ModulePrerelease {
    <#
    .SYNOPSIS
        Returns a module's prerelease label (PrivateData.PSData.Prerelease), or '' for a stable release.
    .PARAMETER Module
        A PSModuleInfo from Get-Module.
    .EXAMPLE
        Get-Module -ListAvailable PoShLog | ForEach-Object { Get-ModulePrerelease -Module $_ }
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [System.Management.Automation.PSModuleInfo]$Module
    )

    $privateData = $Module.PrivateData
    if ($privateData -is [System.Collections.IDictionary] -and $privateData.Contains('PSData')) {
        $psData = $privateData['PSData']
        if ($psData -is [System.Collections.IDictionary] -and $psData.Contains('Prerelease') -and $psData['Prerelease']) {
            return [string]$psData['Prerelease']
        }
    }
    return ''
}

function Install-NugetProvider {
    <#
    .SYNOPSIS
        Installs the NuGet package provider when it is missing. PowerShellGet fallback only.
    .EXAMPLE
        Install-NugetProvider
    #>
    [CmdletBinding()]
    param ()

    if (-not (Get-PackageProvider -Name 'NuGet' -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name 'NuGet' -Force -Confirm:$false
    }
}

function Set-PsGalleryTrusted {
    <#
    .SYNOPSIS
        Marks PSGallery as trusted when it is not already. PowerShellGet fallback only.
    .EXAMPLE
        Set-PsGalleryTrusted
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param ()

    $psGallery = Get-PSRepository -Name 'PSGallery'
    if ($psGallery.InstallationPolicy -ne 'Trusted' -and $PSCmdlet.ShouldProcess('PSGallery', 'Set InstallationPolicy to Trusted')) {
        Set-PSRepository -Name 'PSGallery' -InstallationPolicy 'Trusted'
    }
}

function Import-RequiredModule {
    <#
    .SYNOPSIS
        Installs a module when no matching copy is installed, then imports it.
    .DESCRIPTION
        An installed copy matches a pin only when both its Version and its prerelease label
        match ('' for a stable release). A pinned copy is imported by its manifest path, because
        Import-Module -RequiredVersion cannot tell a prerelease from the stable release with the
        same number. Installs through PSResourceGet when Install-PSResource exists, and through
        the PowerShellGet bootstrap otherwise.
    .PARAMETER ModuleName
        Name of the module.
    .PARAMETER RequiredVersion
        Exact version to install and import, without the prerelease label.
    .PARAMETER Prerelease
        Prerelease label to pin, such as 'preview3'. Requires -RequiredVersion.
    .PARAMETER Repository
        Repository to install from. Defaults to PSGallery; set it for a private feed or an offline test repository.
    .EXAMPLE
        Import-RequiredModule -ModuleName 'RobocopyPS' -RequiredVersion '0.2.21'
    .EXAMPLE
        Import-RequiredModule -ModuleName 'PoShLog' -RequiredVersion '3.0.0' -Prerelease 'preview3'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ModuleName,

        [version]$RequiredVersion,

        [AllowEmptyString()]
        [string]$Prerelease = '',

        [ValidateNotNullOrEmpty()]
        [string]$Repository = 'PSGallery'
    )

    if ($Prerelease -and -not $RequiredVersion) { throw 'Import-RequiredModule: -Prerelease needs -RequiredVersion.' }

    $findMatch = {
        @(Get-Module -ListAvailable -Name $ModuleName | Where-Object {
                -not $RequiredVersion -or
                ($_.Version -eq $RequiredVersion -and (Get-ModulePrerelease -Module $_) -eq $Prerelease)
            }) | Select-Object -First 1
    }

    $installed = & $findMatch
    if (-not $installed) {
        $fullVersion = ''
        if ($RequiredVersion) { $fullVersion = [string]$RequiredVersion }
        if ($Prerelease) { $fullVersion = '{0}-{1}' -f $RequiredVersion, $Prerelease }

        if (Get-Command -Name 'Install-PSResource' -ErrorAction SilentlyContinue) {
            # PSResourceGet: trusts the repository for this call only, and needs no NuGet provider.
            # A bare -Version is an exact version, not a minimum. Reinstall: PSResourceGet keeps one
            # <Module>\<version> folder per scope, so moving a pin from 3.0.0-preview3 to preview4 or
            # to stable 3.0.0 must replace that folder. Without it the install is skipped with a
            # warning. This branch runs only when no matching copy exists.
            $installParams = @{ Name = $ModuleName; Repository = $Repository; Scope = 'CurrentUser'; TrustRepository = $true; Reinstall = $true }
            if ($fullVersion) { $installParams['Version'] = $fullVersion }
            if ($Prerelease) { $installParams['Prerelease'] = $true }
            Install-PSResource @installParams
        }
        else {
            # PowerShellGet: needs the NuGet provider, which is set up only when installing.
            if ($Prerelease -and -not (Get-Command -Name 'Install-Module').Parameters.ContainsKey('AllowPrerelease')) {
                throw "Import-RequiredModule: this host's Install-Module has no -AllowPrerelease (PowerShellGet 1.0.0.1, as Windows PowerShell ships). Install PSResourceGet or a newer PowerShellGet, or pin a stable version."
            }
            Install-NugetProvider
            # Trust only PSGallery, and only when installing from it. Another feed must already be
            # registered (Register-PSRepository) and may prompt for trust. The guard is tested with
            # mocks; the registration and the prompt are not run (section 3).
            if ($Repository -eq 'PSGallery') { Set-PsGalleryTrusted }
            $installParams = @{ Name = $ModuleName; Repository = $Repository; Force = $true; Scope = 'CurrentUser' }
            if ($fullVersion) { $installParams['RequiredVersion'] = $fullVersion }
            if ($Prerelease) { $installParams['AllowPrerelease'] = $true }
            Install-Module @installParams
        }

        $installed = & $findMatch
        if (-not $installed) { throw "Import-RequiredModule: after the install step, no installed copy of $ModuleName matches version '$fullVersion'. Check the installer's warnings above." }
    }

    if ($RequiredVersion) {
        Import-Module -Name $installed.Path -Force
    }
    else {
        Import-Module -Name $ModuleName -Force
    }
}
