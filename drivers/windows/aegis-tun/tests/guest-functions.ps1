# Вспомогательные функции единого гостевого сценария.
function Invoke-Native([string]$Program, [string[]]$Arguments, [int[]]$Accept = @(0)) {
    & $Program @Arguments | Out-Host
    if ($LASTEXITCODE -notin $Accept) { throw "$Program завершился с кодом $LASTEXITCODE" }
}
function ConvertTo-Utc([string]$Text) {
    # Приведение [DateTime] даёт местное время; сравнивать его с UTC нельзя.
    return [DateTime]::Parse($Text, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime()
}
function Get-BootTime { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() }
function Save-State {
    $script:state | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 $script:statePath
}
function Test-TestSigning {
    # Значение yes/no bcdedit выводит на языке системы.
    $value = & bcdedit.exe /enum '{current}' /v
    if ($LASTEXITCODE -ne 0) { throw 'bcdedit не прочитал текущую запись' }
    return [bool]($value -match '^testsigning\s+(Yes|Да)')
}
function Get-RegistryValue([string]$Key, [string]$Name) {
    # Get-ItemPropertyValue в 5.1 прерывает сценарий даже с SilentlyContinue.
    $item = Get-ItemProperty $Key -ErrorAction SilentlyContinue
    if ($item -and $item.PSObject.Properties[$Name]) { return $item.$Name }
    return $null
}
function Test-SecureBoot {
    # Без ключей Secure Boot переменной UEFI нет и командлет бросает исключение.
    $state = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
    return [bool](Get-RegistryValue $state 'UEFISecureBootEnabled')
}
function Assert-PackageHashes([string]$Directory) {
    $rows = @(Get-Content (Join-Path $Directory 'SHA256SUMS') | Where-Object { $_ })
    if (-not $rows.Count) { throw 'В пакете нет списка SHA256SUMS' }
    foreach ($row in $rows) {
        $hash, $name = $row -split '\s+', 2
        $file = Join-Path $Directory $name
        if (-not (Test-Path $file -PathType Leaf) -or (Get-FileHash $file).Hash -ne $hash) {
            throw "Хеш файла пакета не совпал: $name"
        }
    }
}
function Get-TestDevices {
    @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'SWD\AEGIS\*' })
}
function Assert-ProbeMachine([string]$Path, [string]$Architecture) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = New-Object IO.BinaryReader($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw 'У пробы нет заголовка PE' }
        $stream.Position = 0x3c
        $offset = $reader.ReadUInt32()
        if ($offset -gt $stream.Length - 6) { throw 'Неверное смещение PE' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Неверная подпись PE' }
        $machine = $reader.ReadUInt16()
        $expected = if ($Architecture -eq 'ARM64') { 0xaa64 } else { 0x8664 }
        if ($machine -ne $expected) { throw 'Архитектура Rust-пробы не совпала с гостем' }
    } finally { $reader.Dispose(); $stream.Dispose() }
}
function Assert-Removed {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        $devices = @(Get-TestDevices)
        $driver = Get-CimInstance Win32_SystemDriver -Filter "Name='AegisTun'"
        if ($devices.Count -eq 0 -and (-not $driver -or $driver.State -eq 'Stopped')) { return }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw 'Адаптер не удалился или драйвер не выгрузился за 30 секунд'
}
function Get-Package {
    @(Get-WindowsDriver -Online | Where-Object {
        (Split-Path $_.OriginalFileName -Leaf) -eq 'aegis-tun.inf' -and $_.ProviderName -eq 'AEGIS'
    })
}
function Install-Package {
    if (@(Get-Package).Count -ne 0) { throw 'Существующий пакет aegis-tun не принят как свой' }
    Invoke-Native pnputil.exe @('/add-driver', $script:state.inf, '/install')
    $packages = @(Get-Package)
    if ($packages.Count -ne 1 -or $packages[0].Driver -notmatch '^oem[0-9]+\.inf$') {
        throw 'Не удалось однозначно определить установленный пакет'
    }
    $script:state.oem = $packages[0].Driver
    Save-State
}
function Remove-Package {
    Assert-Removed
    $packages = @(Get-Package)
    if ($packages.Count -ne 1 -or $packages[0].Driver -ne $script:state.oem) {
        throw 'Опубликованное имя пакета изменилось'
    }
    Invoke-Native pnputil.exe @('/delete-driver', $script:state.oem, '/uninstall')
    if (@(Get-Package).Count -ne 0) { throw 'Пакет остался после удаления' }
    $script:state.oem = ''
    Save-State
}
function Remove-AbsentNode {
    # pnputil /delete-driver оставляет отсутствующий узел вместе с его сетевым
    # интерфейсом и сохранёнными адресами, поэтому узел удаляется отдельно.
    Assert-Removed
    foreach ($device in @(Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\AEGIS\*' })) {
        Invoke-Native pnputil.exe @('/remove-device', $device.InstanceId)
    }
}
function Get-Residue {
    if (Get-Service AegisTunProbe -ErrorAction SilentlyContinue) { 'служба пробы' }
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\AegisTun') { 'служба драйвера' }
    foreach ($package in @(Get-Package)) { "пакет $($package.Driver)" }
    Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\AEGIS\*' } | ForEach-Object { "узел $($_.InstanceId)" }
    Get-ChildItem "$env:windir\System32\DriverStore\FileRepository\aegis-tun*",
        "$env:windir\System32\drivers\aegis-tun*" -ErrorAction SilentlyContinue | ForEach-Object { "файл $($_.FullName)" }
    Get-NetIPAddress -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -in @('192.0.2.1', '2001:db8::1') } | ForEach-Object { "адрес $($_.IPAddress)" }
}
function Get-ConnectionRecord {
    # Имя подключения Windows хранит и после удаления отсутствующего узла; при
    # следующем создании адаптера она сама заменяет запись, они не копятся.
    $network = 'HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}'
    foreach ($key in @(Get-ChildItem $network | Where-Object PSChildName -like '{*')) {
        $id = Get-RegistryValue "$network\$($key.PSChildName)\Connection" 'PnPInstanceId'
        if ("$id" -like 'SWD\AEGIS\*') { "подключение $($key.PSChildName)" }
    }
}
function Test-LiveRemoval {
    # PnP пробует выгрузить драйвер один раз, при удалении узла. Дескриптор
    # службы в этот миг ещё открыт, и драйвер обязан дождаться его закрытия.
    for ($i = 1; $i -le 10; $i++) {
        $null = Start-Probe "live-remove-$i"
        $device = @(Get-TestDevices)[0]
        Invoke-Native pnputil.exe @('/remove-device', $device.InstanceId)
        (Get-Service AegisTunProbe).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        Assert-Removed
        if (@(Get-ConnectionRecord).Count) { throw 'После удаления живого узла осталось подключение' }
    }
}
function Start-Probe([string]$Label) {
    if ((Get-FileHash $script:state.probe).Hash -ne $script:state.probeHash) { throw 'Бинарник пробы изменился' }
    $runDir = Join-Path $script:Attempt $Label
    New-Item -ItemType Directory -Path $runDir | Out-Null
    $binaryPath = '"' + $script:state.probe + '" service "' + $runDir + '"'
    # Через sc.exe нельзя: PowerShell 5.1 теряет кавычки внутри аргумента.
    $changed = Get-CimInstance Win32_Service -Filter "Name='AegisTunProbe'" |
        Invoke-CimMethod -MethodName Change -Arguments @{ PathName = $binaryPath }
    if ($changed.ReturnValue -ne 0) { throw "Путь службы не записан, код $($changed.ReturnValue)" }
    Start-Service AegisTunProbe
    (Get-Service AegisTunProbe).WaitForStatus('Running', [TimeSpan]::FromSeconds(50))
    $ready = Get-Content (Join-Path $runDir 'ready.json') -Raw | ConvertFrom-Json
    $svc = Get-CimInstance Win32_Service -Filter "Name='AegisTunProbe'"
    if ($ready.pid -ne $svc.ProcessId -or $ready.index -eq 0) { throw 'Неверная готовность службы' }
    $devices = @(Get-TestDevices)
    if ($devices.Count -ne 1 -or $devices[0].Status -ne 'OK') { throw 'Устройство не готово' }
    foreach ($binding in @('ms_tcpip', 'ms_tcpip6')) {
        $adapter = Get-NetAdapter -IncludeHidden | Where-Object ifIndex -eq $ready.index
        if (-not (Get-NetAdapterBinding -Name $adapter.Name -ComponentID $binding).Enabled) {
            throw "Нет привязки $binding"
        }
    }
    Set-NetIPInterface -InterfaceIndex $ready.index -NlMtuBytes 1280 -Forwarding Disabled -Dhcp Disabled
    # Только активное хранилище: иначе адреса останутся в реестре после удаления адаптера.
    New-NetIPAddress -InterfaceIndex $ready.index -IPAddress '192.0.2.1' -PrefixLength 24 `
        -PolicyStore ActiveStore | Out-Null
    New-NetIPAddress -InterfaceIndex $ready.index -IPAddress '2001:db8::1' -PrefixLength 64 `
        -PolicyStore ActiveStore | Out-Null
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $ip = @(Get-NetIPAddress -InterfaceIndex $ready.index | Where-Object {
            $_.IPAddress -in @('192.0.2.1', '2001:db8::1') -and $_.AddressState -eq 'Preferred'
        })
        if ($ip.Count -eq 2) { return $ready }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw 'Адреса тестового интерфейса не готовы'
}
function Test-Packets {
    Invoke-Native ping.exe @('-4', '-n', '3', '-w', '2000', '-f', '-l', '1252', '192.0.2.2')
    Invoke-Native ping.exe @('-6', '-n', '3', '-w', '2000', '-l', '1232', '2001:db8::2')
}
function Stop-Probe {
    Stop-Service AegisTunProbe
    (Get-Service AegisTunProbe).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Assert-Removed
}
function Get-PoolCounter([string]$Name) {
    $line = @((& verifier.exe /query) -match "^\s*$Name`:")
    if (-not $line) { throw "Verifier не отдал счётчик: $Name" }
    return [int]($line[0] -replace '\D', '')
}
function Test-LowResources {
    # Систематический класс 19 здесь не годится: после каждой выгрузки драйвер
    # грузится по новому адресу, и Verifier вечно роняет первое же выделение.
    # Случайные отказы с малой вероятностью доходят до разных мест.
    $results = @()
    for ($i = 1; $i -le 120; $i++) {
        $row = [ordered]@{ cycle = $i; opened = $false; packets = $false; probe = ''; error = ''; attempted = 0; injected = 0 }
        $attempted = Get-PoolCounter 'Pool Allocations Attempted'
        $injected = Get-PoolCounter 'Pool Allocations Failed Deliberately'
        try {
            $null = Start-Probe "resources-$i"
            $row.opened = $true
            Test-Packets
            $row.packets = $true
        } catch { $row.error = $_.Exception.Message }
        $reason = Join-Path $script:Attempt "resources-$i\error.txt"
        $service = Get-Service AegisTunProbe
        if ($service.Status -eq 'Running') { Stop-Service AegisTunProbe }
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        Assert-Removed
        if (Test-Path $reason) { $row.probe = [IO.File]::ReadAllText($reason) }
        $row.attempted = (Get-PoolCounter 'Pool Allocations Attempted') - $attempted
        $row.injected = (Get-PoolCounter 'Pool Allocations Failed Deliberately') - $injected
        $results += $row
        ConvertTo-Json @($results) | Set-Content -Encoding UTF8 (Join-Path $script:Attempt 'resources.json')
    }
    & verifier.exe /query | Out-File (Join-Path $script:Attempt 'resources-verifier.txt')
    $failed = @($results | Where-Object { $_.injected -gt 0 })
    $deep = @($failed | Where-Object { $_.attempted -gt 2 })
    $worked = @($results | Where-Object { $_.packets })
    Write-Host "Циклов $($results.Count), с отказами $($failed.Count), из них глубже открытия сеанса $($deep.Count), с пакетами $($worked.Count)"
    if (-not $deep.Count) { throw 'Отказы не дошли до кода сеанса: проверка ничего не доказала' }
    if (-not $worked.Count) { throw 'Ни один цикл не дошёл до обмена пакетами' }
    if ($worked[-1].cycle -le $failed[0].cycle) { throw 'После отказа адаптер больше не работал' }
}
function Collect-Evidence {
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    $directory = Join-Path $script:Attempt "collect-$stamp"
    New-Item -ItemType Directory -Path $directory | Out-Null
    & verifier.exe /query 2>&1 | Out-File (Join-Path $directory 'verifier.txt')
    & pnputil.exe /enum-drivers | Out-File (Join-Path $directory 'drivers.txt')
    Get-TestDevices | Select-Object InstanceId, Status, Problem | ConvertTo-Json |
        Set-Content (Join-Path $directory 'devices.json')
    Get-CimInstance Win32_SystemDriver -Filter "Name='AegisTun'" |
        Select-Object Name, State, Started | ConvertTo-Json | Set-Content (Join-Path $directory 'driver.json')
    foreach ($path in @('C:\Windows\MEMORY.DMP', 'C:\Windows\Minidump\*.dmp')) {
        Get-ChildItem $path -ErrorAction SilentlyContinue | Where-Object {
            $_.LastWriteTimeUtc -ge (ConvertTo-Utc $script:state.started)
        } | Copy-Item -Destination $directory
    }
    Get-ChildItem $directory -File | Get-FileHash -Algorithm SHA256 |
        Select-Object Hash, @{n='File';e={Split-Path $_.Path -Leaf}} |
        ConvertTo-Json | Set-Content (Join-Path $directory 'hashes.json')
}
