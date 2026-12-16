<#
Единая точка входа для выделенного гостя Windows 11. Ничего не скачивает.
Prepare собирает оба драйвера и подписывает тестовым сертификатом либо берёт
готовый подписанный пакет (-Package), затем готовит Verifier. После перезагрузки Exercise проверяет пакеты и жизненный цикл.
Collect доступен после сбоя; Cleanup снимает пакет, VerifyCleanup проверяет
состояние после последней перезагрузки. Снимок делает координатор.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Inventory', 'Prepare', 'Exercise', 'LowResources', 'ExerciseLowResources',
        'Collect', 'Cleanup', 'VerifyCleanup')][string]$Phase,
    [Parameter(Mandatory)][string]$Attempt,
    [ValidateSet('ARM64', 'x64')][string]$Platform = 'ARM64',
    [ValidateSet('ARM64', 'x64')][string]$ProbePlatform = $Platform,
    [string]$Probe = '',
    [string]$Package = '',
    [string]$SourceCommit = '',
    [string]$SnapshotReceipt = '',
    [string]$KitVersion = '10.0.26100.0',
    [ValidateRange(1, 1200)][int]$LoadSeconds = 600,
    [switch]$Reboot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'guest-functions.ps1')
. (Join-Path $PSScriptRoot 'guest-traffic.ps1')
$driverRoot = Split-Path $PSScriptRoot
$statePath = Join-Path $Attempt 'state.json'
# verifier.exe: 0 — применено, 2 — применится после перезагрузки.
$verifierCodes = @(0, 2)

function Prepare-Attempt {
    if (Test-Path $Attempt) { throw 'Для новой попытки нужен новый каталог' }
    if ($SourceCommit -notmatch '^[0-9a-f]{40}$' -or -not $SnapshotReceipt) {
        throw 'Нужны полный коммит и квитанция снимка координатора'
    }
    if (-not (Test-Path $Probe -PathType Leaf)) { throw 'Нет собранной Rust-пробы' }
    Assert-ProbeMachine $Probe $ProbePlatform
    if ((Get-PSDrive C).Free -lt 15GB) { throw 'На C: меньше 15 ГиБ' }
    if (Get-Service AegisTunProbe -ErrorAction SilentlyContinue) { throw 'Тестовая служба уже есть' }
    if (@(Get-TestDevices).Count -or @(Get-Package).Count) { throw 'Стенд содержит чужую установку aegis-tun' }
    $memory = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
    $verified = Get-RegistryValue $memory 'VerifyDrivers'
    if ($verified) { throw 'Уже настроен Driver Verifier; нужен чистый снимок' }
    if (Test-SecureBoot) { throw 'Secure Boot включён; настройки гостя меняет координатор' }
    New-Item -ItemType Directory -Path $Attempt | Out-Null
    Invoke-Native icacls.exe @($Attempt, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    Start-Transcript -Path (Join-Path $Attempt 'Prepare.log') | Out-Null
    $script:state = [ordered]@{
        schema = 1; started = [DateTime]::UtcNow.ToString('o'); source = $SourceCommit
        snapshot = $SnapshotReceipt; platform = $Platform; probePlatform = $ProbePlatform
        stage = 'preparing'; oem = ''
        boot = (Get-BootTime).ToString('o')
        probe = (Resolve-Path $Probe).Path; probeHash = (Get-FileHash $Probe).Hash
        inf = ''; certificate = ''; importedStores = @(); testsigningSet = $false
    }
    Save-State
    if ($Package) {
        # Гость без инструментов: пакет собран и подписан на другой машине.
        Copy-Item -Recurse $Package (Join-Path $Attempt 'package')
        Assert-PackageHashes (Join-Path $Attempt 'package')
    } else {
        & (Join-Path $PSScriptRoot 'Get-DriverToolchain.ps1') -KitVersion $KitVersion |
            Set-Content (Join-Path $Attempt 'toolchain.json')
        & (Join-Path $driverRoot 'build-driver.ps1') -Platform All -Configuration Debug -TestSign `
            -CodeAnalysis -WindowsTargetPlatformVersion $KitVersion -OutDir (Join-Path $Attempt 'package')
    }
    $script:state.inf = Join-Path $Attempt "package\$Platform\aegis-tun.inf"
    $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        (Join-Path $Attempt 'package\aegis-tun-test.cer'))
    if ($certificate.Subject -ne 'CN=AEGIS aegis-tun test signing') { throw 'Неверный тестовый сертификат' }
    $script:state.certificate = $certificate.Thumbprint
    foreach ($store in @('Root', 'TrustedPublisher')) {
        if (-not (Test-Path "Cert:\LocalMachine\$store\$($certificate.Thumbprint)")) {
            Import-Certificate -FilePath (Join-Path $Attempt 'package\aegis-tun-test.cer') `
                -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            $script:state.importedStores += $store
            Save-State
        }
    }
    $signature = Get-AuthenticodeSignature (Join-Path $Attempt "package\$Platform\aegis-tun.sys")
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
        throw 'Тестовая подпись драйвера не подтвердилась'
    }
    Install-Package
    if (-not (Test-TestSigning)) {
        Invoke-Native bcdedit.exe @('/set', 'testsigning', 'on')
        $script:state.testsigningSet = $true
        Save-State
    }
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name CrashDumpEnabled -Value 2
    Get-CimInstance Win32_PageFileUsage | Select-Object AllocatedBaseSize, CurrentUsage |
        ConvertTo-Json | Set-Content (Join-Path $Attempt 'pagefile.json')
    # Стандартные классы Windows 11 + NDIS/WIFI и целостность кода.
    Invoke-Native verifier.exe @('/ruleclasses', '1', '2', '4', '5', '6', '8', '9', '12',
        '18', '34', '37', '22', '26', '/driver', 'aegis-tun.sys') $verifierCodes
    Invoke-Native verifier.exe @('/bootmode', 'resetonbootfail') $verifierCodes
    $script:state.stage = 'prepared'
    Save-State
}

function New-ProbeService {
    if (Get-Service AegisTunProbe -ErrorAction SilentlyContinue) { return }
    New-Service -Name AegisTunProbe -BinaryPathName ('"' + $script:state.probe + '" service "' + $Attempt + '"') `
        -StartupType Manual | Out-Null
}

function Exercise-Attempt {
    if ($script:state.stage -ne 'prepared') { throw 'Попытка не готова или уже исполнена' }
    $boot = (Get-BootTime)
    if ($boot -le (ConvertTo-Utc $script:state.boot)) { throw 'После Prepare нужна перезагрузка' }
    $settings = & verifier.exe /querysettings
    if ($LASTEXITCODE -ne 0 -or ($settings -join "`n") -notmatch 'aegis-tun\.sys') {
        throw 'Verifier не настроен на aegis-tun.sys'
    }
    $settings | Set-Content (Join-Path $Attempt 'verifier-settings.txt')
    Assert-Removed
    New-ProbeService
    $script:state.stage = 'exercising'
    Save-State
    $ready = Start-Probe 'load'
    Invoke-Native verifier.exe @('/query')
    $deadline = (Get-Date).AddSeconds($LoadSeconds)
    Test-Packets
    Test-MtuLimit $ready.index
    & (Join-Path $PSScriptRoot 'Test-DeviceAccess.ps1') -Directory $Attempt | Out-Host
    do {
        Test-Transport $ready.index
        Test-Packets
    } while ((Get-Date) -lt $deadline)
    Get-NetAdapterStatistics -Name (Get-NetAdapter -IncludeHidden | Where-Object ifIndex -eq $ready.index).Name |
        ConvertTo-Json | Set-Content (Join-Path $Attempt 'statistics.json')
    Stop-Probe
    for ($i = 1; $i -le 20; $i++) {
        $ready = Start-Probe "crash-$i"
        Test-Packets
        $svc = Get-CimInstance Win32_Service -Filter "Name='AegisTunProbe'"
        $process = Get-Process -Id $ready.pid
        if ($process.Path -ne $script:state.probe -or $svc.ProcessId -ne $ready.pid) { throw 'PID службы изменился' }
        Stop-Process -InputObject $process -Force
        if (-not $process.WaitForExit(30000)) { throw 'Процесс завис в завершении' }
        (Get-Service AegisTunProbe).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        Assert-Removed
    }
    for ($i = 1; $i -le 50; $i++) {
        $null = Start-Probe "stop-$i"
        Test-Packets
        Stop-Probe
    }
    $null = Start-Probe 'pnp-disable'
    $device = @(Get-TestDevices)[0]
    Invoke-Native pnputil.exe @('/disable-device', $device.InstanceId)
    (Get-Service AegisTunProbe).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Assert-Removed
    # Запрет устройства Windows хранит и после удаления узла; новое создание обязано его снять.
    $null = Start-Probe 'after-disable'
    Test-Packets
    Stop-Probe
    Remove-Package
    Install-Package
    $null = Start-Probe 'reinstalled'
    Test-Packets
    Stop-Probe
    Test-LiveRemoval
    $script:state.stage = 'exercised'
    Save-State
}

function Cleanup-Attempt {
    $svc = Get-CimInstance Win32_Service -Filter "Name='AegisTunProbe'"
    if ($svc) {
        if (-not $svc.PathName.StartsWith('"' + $script:state.probe + '" service "')) {
            throw 'Путь службы изменился; удаление отклонено'
        }
        if ($svc.State -ne 'Stopped') { Stop-Probe }
        Invoke-Native sc.exe @('delete', 'AegisTunProbe')
    }
    Assert-Removed
    Remove-AbsentNode
    if ($script:state.oem) { Remove-Package }
    Invoke-Native verifier.exe @('/reset') $verifierCodes
    foreach ($store in $script:state.importedStores) {
        Remove-Item "Cert:\LocalMachine\$store\$($script:state.certificate)"
    }
    if ($script:state.testsigningSet) { Invoke-Native bcdedit.exe @('/set', 'testsigning', 'off') }
    $script:state.stage = 'cleanup-pending-boot'
    $script:state.boot = (Get-BootTime).ToString('o')
    Save-State
}

if ($Phase -eq 'Inventory') {
    & (Join-Path $PSScriptRoot 'Get-DriverToolchain.ps1') -KitVersion $KitVersion
    exit 0
}
if ($Phase -eq 'Prepare') {
    try { Prepare-Attempt } finally {
        # До создания каталога журнала ещё нет; ошибка остановки скрыла бы причину отказа.
        try { Stop-Transcript | Out-Null } catch [InvalidOperationException] { Write-Verbose 'Журнал не открыт' }
    }
} else {
    $state = Get-Content $statePath -Raw | ConvertFrom-Json
    Start-Transcript -Path (Join-Path $Attempt ("$Phase-" + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '.log')) | Out-Null
    try {
        switch ($Phase) {
            'Exercise' { Exercise-Attempt }
            'Collect' { Collect-Evidence }
            'Cleanup' { Cleanup-Attempt }
            'LowResources' {
                if ($state.stage -notin @('prepared', 'exercised')) { throw 'Попытка не готова' }
                # Учёт пула остаётся включённым: утечка на пути отказа видна при выгрузке.
                # Класса 22 здесь нет: он берёт под проверку и ndis.sys, и отказы
                # получала бы сама NDIS, а не только испытуемый драйвер.
                Invoke-Native verifier.exe @('/ruleclasses', '1', '2', '3', '4', '5', '6', '8', '9', '12',
                    '18', '36', '/driver', 'aegis-tun.sys') $verifierCodes
                # /faults сбросил бы остальные классы, поэтому его параметры задаём сами:
                # 200 из 10000 и минута после загрузки.
                $memory = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
                Set-ItemProperty $memory VerifierFaultProbability 200 -Type DWord
                Set-ItemProperty $memory VerifierFaultBootMinutes 1 -Type DWord
                $state.stage = 'low-resources-prepared'
                $state.boot = (Get-BootTime).ToString('o')
                Save-State
            }
            'ExerciseLowResources' {
                if ($state.stage -ne 'low-resources-prepared' -or
                    (Get-BootTime) -le (ConvertTo-Utc $state.boot)) {
                    throw 'Нужна перезагрузка после LowResources'
                }
                New-ProbeService
                Test-LowResources
                $state.stage = 'low-resources-observed'
                Save-State
            }
            'VerifyCleanup' {
                if ($state.stage -ne 'cleanup-pending-boot' -or
                    (Get-BootTime) -le (ConvertTo-Utc $state.boot)) {
                    throw 'Нужна перезагрузка после Cleanup'
                }
                Assert-Removed
                $residue = @(Get-Residue)
                $residue | ForEach-Object { Write-Host "ОСТАТОК: $_" }
                if ($residue.Count) { throw "Остатков после удаления: $($residue.Count)" }
                Write-Host 'Остатков нет: службы, пакет, файлы, узлы и адреса удалены'
                Get-ConnectionRecord | ForEach-Object { Write-Host "ЗАПИСЬ WINDOWS: $_" }
                $state.stage = 'removed'
                Save-State
            }
        }
    } finally {
        Collect-Evidence
        Stop-Transcript | Out-Null
    }
}
if ($Reboot) { Restart-Computer -Force }
