<#
Дамп ядра в выделенном госте. Только для отдельной копии машины.
Enable   сохраняет прежние настройки и готовит дамп ядра и файл подкачки;
Crash    вызывает контрольный синий экран CRITICAL_PROCESS_DIED (0xEF);
Verify   проверяет, что после перезагрузки появился новый дамп;
Restore  возвращает прежние настройки.
После Enable и Restore нужна перезагрузка.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Enable', 'Crash', 'Verify', 'Restore')][string]$Action,
    [Parameter(Mandatory)][string]$StatePath,
    [ValidateRange(1024, 16384)][int]$PagefileMB = 4096
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$control = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
$memory = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
$dump = 'C:\Windows\MEMORY.DMP'

function Read-Value([string]$Key, [string]$Name) {
    $item = Get-ItemProperty $Key
    if ($item.PSObject.Properties[$Name]) { return $item.$Name }
    return $null
}

function Write-State($Value) {
    # Сброс на диск обязателен: сразу после Crash отложенная запись теряется.
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json))
    $stream = New-Object IO.FileStream($StatePath, [IO.FileMode]::Create)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}

switch ($Action) {
    'Enable' {
        if (Test-Path $StatePath) { throw 'Состояние уже записано; сначала нужен Restore' }
        if ((Get-PSDrive C).Free -lt ($PagefileMB * 1MB + 5GB)) { throw 'Мало места для файла подкачки и дампа' }
        $previous = [ordered]@{
            CrashDumpEnabled = Read-Value $control 'CrashDumpEnabled'
            AlwaysKeepMemoryDump = Read-Value $control 'AlwaysKeepMemoryDump'
            PagingFiles = @(Read-Value $memory 'PagingFiles')
        }
        Write-State $previous
        Set-ItemProperty $control -Name CrashDumpEnabled -Value 2 -Type DWord
        Set-ItemProperty $control -Name AlwaysKeepMemoryDump -Value 1 -Type DWord
        Set-ItemProperty $memory -Name PagingFiles -Type MultiString -Value @("C:\pagefile.sys $PagefileMB $PagefileMB")
        'Настройки записаны; нужна перезагрузка'
    }
    'Crash' {
        $state = Get-Content $StatePath -Raw | ConvertFrom-Json
        $allocated = (Get-CimInstance Win32_PageFileUsage | Measure-Object AllocatedBaseSize -Sum).Sum
        if ($allocated -lt 1024) { throw "Файл подкачки всего $allocated МБ; после Enable нужна перезагрузка" }
        $state | Add-Member -Force crashRequested ([DateTime]::UtcNow.ToString('o'))
        Write-State $state
        Add-Type -Namespace Aegis -Name Native -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern int RtlSetProcessIsCritical(bool value, IntPtr old, bool checkFlag);
'@
        [Diagnostics.Process]::EnterDebugMode()
        $status = [Aegis.Native]::RtlSetProcessIsCritical($true, [IntPtr]::Zero, $false)
        if ($status -ne 0) { throw ('RtlSetProcessIsCritical: 0x{0:X8}' -f $status) }
        Start-Sleep -Seconds 5 # чтобы журналы успели лечь на диск
        [Environment]::Exit(1)
    }
    'Verify' {
        $state = Get-Content $StatePath -Raw | ConvertFrom-Json
        $file = Get-Item $dump
        if ($file.LastWriteTimeUtc -le [DateTime]::Parse($state.crashRequested).ToUniversalTime()) { throw 'Нового дампа нет' }
        $reader = New-Object IO.BinaryReader([IO.File]::OpenRead($dump))
        try { $signature = [Text.Encoding]::ASCII.GetString($reader.ReadBytes(8)) } finally { $reader.Dispose() }
        if ($signature -ne 'PAGEDU64') { throw "Неверный заголовок дампа: $signature" }
        "Дамп $([int]($file.Length / 1MB)) МБ, $($file.LastWriteTimeUtc.ToString('o')), заголовок $signature"
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting' } -MaxEvents 1 |
            Select-Object TimeCreated, Message | Format-List
    }
    'Restore' {
        $state = Get-Content $StatePath -Raw | ConvertFrom-Json
        Set-ItemProperty $control -Name CrashDumpEnabled -Value $state.CrashDumpEnabled -Type DWord
        if ($null -eq $state.AlwaysKeepMemoryDump) {
            Remove-ItemProperty $control -Name AlwaysKeepMemoryDump -ErrorAction SilentlyContinue
        } else { Set-ItemProperty $control -Name AlwaysKeepMemoryDump -Value $state.AlwaysKeepMemoryDump -Type DWord }
        Set-ItemProperty $memory -Name PagingFiles -Type MultiString -Value @($state.PagingFiles)
        Remove-Item $StatePath
        'Прежние настройки возвращены; нужна перезагрузка'
    }
}
