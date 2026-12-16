#Requires -RunAsAdministrator
# Блокировка сети службой полного туннеля в одноразовом госте, где драйвера нет.
# Служба без драйвера падает, Windows её перезапускает: это худший случай для
# «Отключить» и «Удалить». Сценарий закрывает всю сеть гостя, поэтому запускать
# его надо задачей от SYSTEM. Независимая задача снимает защиту по сроку.
# Утечку подтверждает внешний приёмник: каждая проба несёт имя фазы.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ManifestSha256,
    [Parameter(Mandatory)][string]$Config,
    [Parameter(Mandatory)][string]$Work,
    [Parameter(Mandatory)][string]$Log,
    # Адреса приёмника через запятую: powershell -File не передаёт массивы.
    [Parameter(Mandatory)][string]$Receiver,
    [int]$TcpPort = 18081,
    [int]$UdpPort = 18082,
    [int]$PinnedPort = 18943,
    [ValidateRange(2, 10)][int]$ReleaseMinutes = 10,
    [int]$Rounds = 6,
    [ValidateSet('Live', 'Reboot', 'AfterBoot', 'Probe')][string]$Stage = 'Live',
    [string]$Prefix = 'live'
)
$ErrorActionPreference = 'Stop'
$addresses = [Net.IPAddress[]]($Receiver -split ',')
$service = 'AegisTunnelQA'
$releaseTask = 'AegisTunnelQA-Release'
$bootTask = 'AegisTunnelQA-Boot'
$control = Join-Path $Package 'aegis-winctl.exe'
$phaseFile = "$Log.phase"
$script:failures = 0

function Write-Line([string]$Text) {
    $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $Text
    for ($i = 0; $i -lt 50; $i++) {
        try { [IO.File]::AppendAllText($Log, "$line`r`n"); return } catch { Start-Sleep -Milliseconds 100 }
    }
}
function Assert-That([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if (-not $Condition) { $script:failures++ }
    Write-Line ('{0} {1} {2}' -f $(if ($Condition) { 'ДА ' } else { 'НЕТ' }), $Name, $Detail)
}
function Invoke-Control([string[]]$Arguments) {
    $info = New-Object Diagnostics.ProcessStartInfo $control
    $info.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($info)
    $errors = $process.StandardError.ReadToEndAsync()
    $text = $process.StandardOutput.ReadToEnd() + $errors.Result
    $process.WaitForExit()
    $flat = ($text -replace '\s+', ' ').Trim()
    Write-Line ('winctl {0} exit={1} ms={2} {3}' -f ($Arguments[0..1] -join ' '), $process.ExitCode, $watch.ElapsedMilliseconds, $flat)
    [pscustomobject]@{ Code = $process.ExitCode; Text = $flat }
}
function Get-FilterCount {
    $reply = & $control tunnel status 2>$null | Out-String
    if ($LASTEXITCODE -ne 0) { return -1 }
    ($reply | ConvertFrom-Json).persistent_filter_count
}
function Get-ServiceFacts {
    $entry = Get-CimInstance Win32_Service -Filter "Name='$service'"
    if (-not $entry) { return 'нет' }
    '{0}/{1}/pid={2}' -f $entry.State, $entry.StartMode, $entry.ProcessId
}
function Set-Phase([string]$Name) {
    [IO.File]::WriteAllText($phaseFile, $Name)
    Write-Line "ФАЗА $Name"
}
# Фильтры исчезают раньше, чем команда возвращает управление. Пробы с именем
# LEAK должны закончиться до неё, иначе законная проба выглядела бы утечкой.
function Enter-Release([string]$Name) {
    Set-Phase "releasing-$Name"
    Start-Sleep -Milliseconds 2500
}
# Прямая проба из самого сценария: код 10013 означает отказ фильтра Windows.
function Test-Direct([string]$Name, [int]$Port = $TcpPort, [Net.IPAddress]$Address = $addresses[0]) {
    $client = New-Object Net.Sockets.TcpClient $Address.AddressFamily
    try {
        $client.Connect($Address, $Port)
        $bytes = [Text.Encoding]::ASCII.GetBytes("GET /$Prefix-$Name HTTP/1.0`r`n`r`n")
        $client.GetStream().Write($bytes, 0, $bytes.Length)
        $null = $client.GetStream().ReadByte()
        'открыто'
    } catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        'закрыто:{0}' -f $inner.ErrorCode
    } finally { $client.Close() }
}
function Start-Prober {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Stage Probe -Package "{1}" -ManifestSha256 {2} -Config "{3}" -Work "{4}" -Log "{5}" -Receiver {6} -TcpPort {7} -UdpPort {8} -PinnedPort {9} -Prefix {10}' -f `
        $PSCommandPath, $Package, $ManifestSha256, $Config, $Work, $Log, $Receiver, $TcpPort, $UdpPort, $PinnedPort, $Prefix
    Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList $arguments
}
function Register-Release([string]$Reason) {
    $command = '-NoProfile -Command "& ''{0}'' tunnel restore-internet --service-name {1} *>> ''{2}.release''"' -f $control, $service, $Log
    $due = (Get-Date).AddMinutes($ReleaseMinutes)
    $boot = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT{0}M' -f $ReleaseMinutes
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null = Register-ScheduledTask -Force -TaskName $releaseTask -Settings $settings `
        -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $command) `
        -Trigger @((New-ScheduledTaskTrigger -Once -At $due), $boot) `
        -Principal (New-ScheduledTaskPrincipal -UserId S-1-5-18 -LogonType ServiceAccount -RunLevel Highest)
    Write-Line "СТРАХОВКА задача снимет защиту в $($due.ToUniversalTime().ToString('HH:mm:ssZ')) ($Reason)"
}
function Remove-Tasks {
    foreach ($name in $releaseTask, $bootTask) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}
function Install-Version([string]$Root) {
    Invoke-Control @('client', 'install', '--package', $Package, '--manifest-sha256', $ManifestSha256,
        '--config', $Config, '--root', $Root, '--service', '--start', '--service-name', $service)
}
function Wait-Restart([int]$Seconds = 20) {
    # Самый неудобный момент: диспетчер служб как раз запускает программу.
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if ((Get-Service $service).Status -eq 'StartPending') { return $true }
        Start-Sleep -Milliseconds 5
    }
    $false
}
function Assert-Open([string]$Name) {
    Assert-That "$Name-фильтров-нет" ((Get-FilterCount) -eq 0)
    # Самая длинная пауза перезапуска службы — 15 секунд.
    $bad = 0
    $end = (Get-Date).AddSeconds(18)
    while ((Get-Date) -lt $end) {
        if ((Get-FilterCount) -ne 0 -or (Get-Process aegis-client -ErrorAction SilentlyContinue)) { $bad++ }
        Start-Sleep -Milliseconds 400
    }
    Assert-That "$Name-держится-18-секунд" ($bad -eq 0) "нарушений=$bad служба=$(Get-ServiceFacts)"
    $direct = Test-Direct $Name
    Assert-That "$Name-прямая-сеть" ($direct -eq 'открыто') $direct
}
function Assert-Closed([string]$Name) {
    $count = Get-FilterCount
    Assert-That "$Name-фильтры-стоят" ($count -gt 0) "фильтров=$count служба=$(Get-ServiceFacts)"
    foreach ($address in $addresses) {
        $direct = Test-Direct "LEAK-$Name" $TcpPort $address
        Assert-That "$Name-прямая-сеть-закрыта" ($direct -ne 'открыто') "$($address.AddressFamily) $direct"
    }
    $pinned = Test-Direct "LEAK-$Name-pinned" $PinnedPort
    Assert-That "$Name-адрес-сервера-закрыт-чужой-программе" ($pinned -ne 'открыто') $pinned
}
function Complete-Run {
    foreach ($version in 'v1', 'v2') {
        $root = Join-Path $Work $version
        if (Test-Path -LiteralPath $root) {
            $null = Invoke-Control @('client', 'uninstall', '--root', $root)
            Assert-That "удаление-$version-программ-нет" (-not (Get-ChildItem -Force "$root\bin" -ErrorAction SilentlyContinue))
        }
    }
    Assert-That 'удаление-службы-нет' ((Get-ServiceFacts) -eq 'нет')
    Assert-Open 'uninstalled'
}

if ($Stage -eq 'Probe') {
    # Непрерывные пробы TCP, UDP и DNS по всем адресам приёмника.
    $udp = @{}
    foreach ($address in $addresses) { $udp[$address] = New-Object Net.Sockets.UdpClient $address.AddressFamily }
    while ($true) {
        $phase = try { [IO.File]::ReadAllText($phaseFile) } catch { 'boot-unknown' }
        if ($phase -eq 'stop') { return }
        foreach ($address in $addresses) {
            $payload = [Text.Encoding]::ASCII.GetBytes("$Prefix-$phase")
            foreach ($port in $UdpPort, 53) {
                try { $null = $udp[$address].Send($payload, $payload.Length, (New-Object Net.IPEndPoint $address, $port)) } catch { }
            }
            $client = New-Object Net.Sockets.TcpClient $address.AddressFamily
            try {
                if ($client.ConnectAsync($address, $TcpPort).Wait(400)) {
                    $bytes = [Text.Encoding]::ASCII.GetBytes("GET /$Prefix-$phase HTTP/1.0`r`n`r`n")
                    $client.GetStream().Write($bytes, 0, $bytes.Length)
                }
            } catch { } finally { $client.Close() }
        }
        Start-Sleep -Milliseconds 200
    }
}

$prober = $null
try {
    if ($Stage -ne 'AfterBoot') {
        if (Test-Path -LiteralPath $Work) { throw 'Для попытки нужен новый каталог.' }
        if ((Get-FilterCount) -ne 0 -or (Get-ServiceFacts) -ne 'нет') { throw 'Гость не чист: есть фильтры или служба.' }
        $null = New-Item -ItemType Directory -Path $Work
        Register-Release $Stage
        Set-Phase 'baseline'
        $prober = Start-Prober
        Start-Sleep -Seconds 4
        foreach ($address in $addresses) {
            $direct = Test-Direct 'baseline' $TcpPort $address
            Assert-That 'baseline-прямая-сеть' ($direct -eq 'открыто') "$($address.AddressFamily) $direct"
        }
    }
    if ($Stage -eq 'Live') {
        Set-Phase 'installing'
        $result = Install-Version "$Work\v1"
        Set-Phase 'LEAK-installed'
        Assert-That 'установка-сообщает-что-служба-не-готова' ($result.Code -ne 0)
        Assert-Closed 'installed'
        Set-Phase 'LEAK-crash-loop'
        Start-Sleep -Seconds 8
        Assert-Closed 'crash-loop'
        Set-Phase 'LEAK-killed'
        $killed = 0
        $end = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $end -and $killed -eq 0) {
            $entry = Get-CimInstance Win32_Service -Filter "Name='$service'"
            if ($entry.ProcessId) {
                try { Stop-Process -Id $entry.ProcessId -Force; $killed = $entry.ProcessId } catch { }
            }
        }
        Assert-That 'процесс-убит' ($killed -ne 0) "pid=$killed"
        Assert-Closed 'killed'
        for ($round = 1; $round -le $Rounds; $round++) {
            Enter-Release $round
            $hit = Wait-Restart
            if ($round % 2 -eq 0) { Start-Sleep -Milliseconds (Get-Random -Maximum 1500) }
            $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v1")
            Set-Phase "open-$round"
            Assert-That "отключить-$round-успех" ($result.Code -eq 0) "пойман-запуск=$hit"
            Assert-Open "disconnect-$round"
            Set-Phase "arming-$round"
            $null = Invoke-Control @('client', 'connect', '--root', "$Work\v1")
            Set-Phase "LEAK-armed-$round"
        }
        Set-Phase 'LEAK-upgrade'
        $result = Invoke-Control @('client', 'upgrade', '--root', "$Work\v1", '--new-root', "$Work\v2",
            '--package', $Package, '--manifest-sha256', $ManifestSha256)
        Assert-That 'обновление-успех' ($result.Code -eq 0)
        Assert-Closed 'upgraded'
        Enter-Release 'upgraded'
        $null = Wait-Restart
        $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v2")
        Set-Phase 'open-upgraded'
        Assert-That 'отключить-после-обновления' ($result.Code -eq 0)
        Assert-Open 'upgraded'
        Set-Phase 'arming-damaged'
        $null = Invoke-Control @('client', 'connect', '--root', "$Work\v2")
        Set-Phase 'LEAK-damaged'
        Assert-Closed 'damaged-armed'
        $null = Invoke-Control @('service', 'stop', '--service-name', $service)
        for ($i = 0; $i -lt 100 -and (Test-Path "$Work\v2\bin\aegis-client.exe"); $i++) {
            Remove-Item -Force "$Work\v2\bin\aegis-client.exe" -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 200
        }
        [IO.File]::WriteAllText("$Work\v2\config\aegis.toml", 'повреждено')
        Assert-Closed 'damaged'
        Enter-Release 'damaged'
        $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v2")
        Assert-That 'повреждённая-установка-подсказывает-команду' ($result.Code -ne 0 -and $result.Text -match 'restore-internet')
        foreach ($attempt in 1, 2) {
            $result = Invoke-Control @('tunnel', 'restore-internet', '--service-name', $service)
            Assert-That "вернуть-интернет-$attempt" ($result.Code -eq 0)
        }
        Set-Phase 'open-restored'
        Assert-Open 'restored'
        Complete-Run
    }
    if ($Stage -eq 'Reboot') {
        Set-Phase 'installing'
        $null = Install-Version "$Work\v1"
        Set-Phase 'LEAK-before-reboot'
        Assert-Closed 'before-reboot'
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Stage AfterBoot -Package "{1}" -ManifestSha256 {2} -Config "{3}" -Work "{4}" -Log "{5}" -Receiver {6} -TcpPort {7} -UdpPort {8} -PinnedPort {9} -Prefix {10} -ReleaseMinutes {11}' -f `
            $PSCommandPath, $Package, $ManifestSha256, $Config, $Work, $Log, $Receiver, $TcpPort, $UdpPort, $PinnedPort, $Prefix, $ReleaseMinutes
        $null = Register-ScheduledTask -Force -TaskName $bootTask -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $arguments) `
            -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 1) `
            -Principal (New-ScheduledTaskPrincipal -UserId S-1-5-18 -LogonType ServiceAccount -RunLevel Highest)
        Set-Phase 'LEAK-rebooting'
        Write-Line 'ПЕРЕЗАГРУЗКА'
        Restart-Computer -Force
        # Выход без finally: иначе уборка сняла бы защиту ещё до выключения.
        # Если перезагрузки не будет, защиту снимет задача-страховка.
        [Environment]::Exit(0)
    }
    if ($Stage -eq 'AfterBoot') {
        Set-Phase 'LEAK-after-boot'
        $prober = Start-Prober
        Write-Line "ЗАГРУЗКА $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o'))"
        Assert-Closed 'after-boot'
        Start-Sleep -Seconds 45
        Assert-Closed 'after-boot-45s'
        Enter-Release 'after-boot'
        $null = Wait-Restart
        $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v1")
        Set-Phase 'open-after-boot'
        Assert-That 'отключить-после-перезагрузки' ($result.Code -eq 0)
        Assert-Open 'after-boot'
        Complete-Run
    }
} catch {
    $script:failures++
    Write-Line "СБОЙ $($_.Exception.Message) $($_.InvocationInfo.PositionMessage -replace '\s+', ' ')"
} finally {
    Enter-Release 'final'
    $null = Invoke-Control @('tunnel', 'restore-internet', '--service-name', $service)
    [IO.File]::WriteAllText($phaseFile, 'stop')
    if ($prober) { $null = $prober.WaitForExit(5000) }
    if ((Get-ServiceFacts) -ne 'нет') { $null = Invoke-Control @('service', 'uninstall', '--service-name', $service) }
    Remove-Tasks
    Remove-Item -Recurse -Force -LiteralPath $Work -ErrorAction SilentlyContinue
    Remove-Item -Force $phaseFile -ErrorAction SilentlyContinue
    Write-Line "УБОРКА каталог=$(Test-Path -LiteralPath $Work) служба=$(Get-ServiceFacts) фильтров=$(Get-FilterCount)"
    Write-Line "ИТОГ несовпадений=$script:failures КОНЕЦ"
}
