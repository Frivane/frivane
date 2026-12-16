# Только инвентаризация: установщики, загрузки и принятие лицензий не запускаются.
[CmdletBinding()]
param([string]$KitVersion = '10.0.26100.0')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$instances = @()
if (Test-Path $vswhere) {
    $raw = & $vswhere -products * -version '[17.14,18.0)' -format json -utf8
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось прочитать список Build Tools' }
    $instances = @($raw | ConvertFrom-Json)
}
$components = @('Microsoft.Component.MSBuild', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
    'Microsoft.VisualStudio.Component.VC.Tools.ARM64', 'Component.Microsoft.Windows.DriverKit.BuildTools')
$rows = @()
foreach ($instance in $instances) {
    $present = @{}
    foreach ($component in $components) {
        $matches = @(& $vswhere -products * -version '[17.14,18.0)' -requires $component -property installationPath)
        if ($LASTEXITCODE -ne 0) { throw "Не удалось проверить компонент $component" }
        $present[$component] = $matches -contains $instance.installationPath
    }
    $rows += [ordered]@{ version = $instance.installationVersion; components = $present }
}
$files = @("Include\$KitVersion\km\ndis.h", "Include\$KitVersion\km\ntifs.h",
    "Include\$KitVersion\shared\ndis.h", "Include\$KitVersion\um\Windows.h",
    "Lib\$KitVersion\km\x64\ndis.lib", "Lib\$KitVersion\km\arm64\ndis.lib")
$kitFiles = @{}
foreach ($file in $files) { $kitFiles[$file] = Test-Path (Join-Path $kits $file) }
$toolPaths = @{}
foreach ($tool in @('Inf2Cat.exe', 'InfVerif.exe', 'signtool.exe')) {
    $found = @()
    foreach ($arch in @('arm64', 'x64', 'x86')) {
        foreach ($dir in @("bin\$KitVersion\$arch", "Tools\$KitVersion\$arch", "bin\$arch")) {
            $candidate = Join-Path $kits (Join-Path $dir $tool)
            if (Test-Path $candidate) { $found += $candidate }
        }
    }
    $toolPaths[$tool] = $found
}
$products = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match 'Windows.*(Kit|SDK)' } |
    Select-Object DisplayName, DisplayVersion, EstimatedSize)
$os = Get-CimInstance Win32_OperatingSystem
[ordered]@{
    schema = 1; observed_utc = [DateTime]::UtcNow.ToString('o')
    windows = @{ version = $os.Version; build = $os.BuildNumber; architecture = $os.OSArchitecture }
    free_bytes = (Get-PSDrive C).Free
    build_tools = $rows; kit_version = $KitVersion; kit_files = $kitFiles
    tools = $toolPaths; installed_kit_products = $products
} | ConvertTo-Json -Depth 8
