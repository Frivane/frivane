<#
.SYNOPSIS
  Build the aegis-tun kernel driver package for x64 and/or ARM64.

.DESCRIPTION
  Needs, on the build machine (nothing is downloaded by this script):
    - Visual Studio 2022 Build Tools with "Desktop development with C++",
      the MSVC x64/x86 and ARM64 build tools;
    - the Windows Driver Kit (WDK) matching the installed Windows SDK.
  Produces out\<Platform>\aegis-tun.{sys,inf,cat,pdb} and SHA-256 sums.
  -TestSign signs with a self-signed certificate from the current user's
  store, for machines in test-signing mode only (bcdedit /set testsigning on).
  Production signing (EV certificate + Partner Center attestation) is the
  owner's decision and is not done here.

.EXAMPLE
  .\build-driver.ps1 -Platform All -Configuration Release -TestSign
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [ValidateSet('x64', 'ARM64', 'All')]
    [string]$Platform = 'All',
    [string]$WindowsTargetPlatformVersion = '',
    [string]$OutDir = (Join-Path $PSScriptRoot 'out'),
    [switch]$TestSign,
    [string]$CertSubject = 'CN=AEGIS aegis-tun test signing',
    [string]$Inf2CatX64 = '10_VB_X64',
    [string]$Inf2CatArm64 = '10_VB_ARM64',
    [switch]$CodeAnalysis
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
}

function Find-MSBuild {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) {
        Fail "vswhere.exe not found: install Visual Studio 2022 Build Tools with C++."
    }
    # The WDK 26100 targets load InfVerif.dll of the MSBuild process bitness and
    # ship it for x64 and arm64 only, so the 32-bit MSBuild cannot be used.
    $native = if ((Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture -eq 12) { 'arm64' } else { 'amd64' }
    $path = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
        -find "MSBuild\**\Bin\$native\MSBuild.exe" | Select-Object -First 1
    if (-not $path) {
        Fail "MSBuild not found by vswhere."
    }
    return $path
}

function Find-KitsRoot {
    $root = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
    if (-not (Test-Path $root)) {
        Fail "Windows Kits 10 not found at ${root}: install the Windows SDK and the WDK."
    }
    return $root
}

function Find-WdkVersion([string]$KitsRoot, [string]$Requested) {
    $candidates = Get-ChildItem (Join-Path $KitsRoot 'Include') -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'km\ndis.h') } |
        Sort-Object { [version]$_.Name } -Descending
    if ($Requested) {
        $match = $candidates | Where-Object { $_.Name -eq $Requested }
        if (-not $match) {
            Fail "WDK headers (km\ndis.h) for $Requested are not installed."
        }
        return $Requested
    }
    if (-not $candidates) {
        Fail "No WDK found: km\ndis.h is missing under $KitsRoot\Include. Install the WDK."
    }
    return $candidates[0].Name
}

function Find-KitTool([string]$KitsRoot, [string]$Version, [string]$Name, [string[]]$Arches) {
    foreach ($arch in $Arches) {
        foreach ($dir in @("bin\$Version\$arch", "Tools\$Version\$arch", "bin\$arch")) {
            $candidate = Join-Path $KitsRoot (Join-Path $dir $Name)
            if (Test-Path $candidate) {
                return $candidate
            }
        }
    }
    Fail "$Name not found in the Windows Kits for $Version."
}

function Get-TestCertificate([string]$Subject) {
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date).AddDays(7) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        # The private key stays non-exportable in this user's store.
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
            -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable `
            -HashAlgorithm SHA256 -NotAfter (Get-Date).AddMonths(6)
    }
    return $cert
}

$project = Join-Path $PSScriptRoot 'aegis-tun.vcxproj'
$msbuild = Find-MSBuild
$kits = Find-KitsRoot
$wdk = Find-WdkVersion $kits $WindowsTargetPlatformVersion
$inf2cat = Find-KitTool $kits $wdk 'Inf2Cat.exe' @('x86', 'x64')
$infverif = Find-KitTool $kits $wdk 'infverif.exe' @('x64', 'x86')
$signtool = $null
if ($TestSign) {
    $signtool = Find-KitTool $kits $wdk 'signtool.exe' @('x64', 'x86')
}
$platforms = if ($Platform -eq 'All') { @('x64', 'ARM64') } else { @($Platform) }

Write-Host "MSBuild : $msbuild"
Write-Host "WDK     : $wdk"
Write-Host "Targets : $($platforms -join ', ') $Configuration"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# The list is appended per platform below; never keep sums of an older build.
Remove-Item (Join-Path $OutDir 'SHA256SUMS') -ErrorAction SilentlyContinue
$certificate = $null
if ($TestSign) {
    $certificate = Get-TestCertificate $CertSubject
    Export-Certificate -Cert $certificate -FilePath (Join-Path $OutDir 'aegis-tun-test.cer') | Out-Null
    Write-Host "Test certificate: $($certificate.Thumbprint) ($CertSubject)"
}

foreach ($arch in $platforms) {
    $arguments = @(
        $project, '/nologo', '/m', '/t:Rebuild',
        "/p:Configuration=$Configuration", "/p:Platform=$arch",
        "/p:WindowsTargetPlatformVersion=$wdk"
    )
    if ($CodeAnalysis) {
        $arguments += '/p:RunCodeAnalysis=true'
        $arguments += '/p:CodeAnalysisTreatWarningsAsErrors=true'
    }
    & $msbuild @arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "MSBuild failed for $arch ($LASTEXITCODE)."
    }

    $built = Join-Path $PSScriptRoot "build\$arch\$Configuration"
    $package = Join-Path $OutDir $arch
    if (Test-Path $package) {
        Remove-Item -Recurse -Force $package
    }
    New-Item -ItemType Directory -Force -Path $package | Out-Null
    foreach ($file in @('aegis-tun.sys', 'aegis-tun.pdb')) {
        $source = Get-ChildItem -Path $built -Recurse -Filter $file | Select-Object -First 1
        if (-not $source) {
            Fail "$file was not produced under $built."
        }
        Copy-Item $source.FullName $package
    }
    # The stamped INF (DriverVer) from the build, or the source INF.
    $stamped = Get-ChildItem -Path $built -Recurse -Filter 'aegis-tun.inf' | Select-Object -First 1
    Copy-Item $(if ($stamped) { $stamped.FullName } else { Join-Path $PSScriptRoot 'aegis-tun.inf' }) $package

    & $infverif /w (Join-Path $package 'aegis-tun.inf')
    if ($LASTEXITCODE -ne 0) {
        Fail "InfVerif rejected the INF for $arch ($LASTEXITCODE)."
    }

    $os = if ($arch -eq 'x64') { $Inf2CatX64 } else { $Inf2CatArm64 }
    & $inf2cat "/driver:$package" "/os:$os" /uselocaltime
    if ($LASTEXITCODE -ne 0) {
        Fail "Inf2Cat failed for $arch with /os:$os ($LASTEXITCODE)."
    }

    if ($TestSign) {
        foreach ($file in @('aegis-tun.sys', 'aegis-tun.cat')) {
            & $signtool sign /fd SHA256 /sha1 $certificate.Thumbprint /s My (Join-Path $package $file)
            if ($LASTEXITCODE -ne 0) {
                Fail "signtool failed on $file for $arch ($LASTEXITCODE)."
            }
        }
    }

    Get-ChildItem $package -File | ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLowerInvariant()
        "$hash  $arch/$($_.Name)"
    } | Tee-Object -Append -FilePath (Join-Path $OutDir 'SHA256SUMS')
}

Write-Host ''
Write-Host "Packages: $OutDir"
if ($TestSign) {
    Write-Host 'On the TEST machine only (elevated PowerShell):'
    Write-Host '  bcdedit /set testsigning on   # then reboot'
    Write-Host '  Import-Certificate -FilePath aegis-tun-test.cer -CertStoreLocation Cert:\LocalMachine\Root'
    Write-Host '  Import-Certificate -FilePath aegis-tun-test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher'
    Write-Host '  pnputil /add-driver <arch>\aegis-tun.inf /install'
}
