#Requires -RunAsAdministrator
# Полный туннель через драйвер aegis-tun в одноразовом госте с testsigning.
# Комплект сам ставит и снимает пакет драйвера. Запускать задачей от SYSTEM:
# сценарий закрывает прямую сеть. Независимая задача снимает защиту по сроку.
# Внешний приёмник отвечает, откуда пришла проба: tunnel (от сервера) или
# direct (прямо из гостя), и пишет каждую пробу вместе с именем фазы.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ManifestSha256,
    # Второй комплект с другим пакетом драйвера.
    [Parameter(Mandatory)][string]$OtherPackage,
    [Parameter(Mandatory)][string]$OtherManifestSha256,
    [Parameter(Mandatory)][string]$Config,
    # JSON с полями far4, far6, near4, near6.
    [Parameter(Mandatory)][string]$Addresses,
    # Тестовый сертификат драйвера: сценарий на время убирает доверие к нему (только AegisTun).
    [string]$Certificate,
    # Wintun: комплекты схемы 21; вместо недоверенного драйвера ставится комплект
    # со своим драйвером (OwnDriver*), который без тестового режима отклоняется кодом 4.
    [ValidateSet('AegisTun', 'Wintun')][string]$Adapter = 'AegisTun',
    [string]$OwnDriverPackage,
    [string]$OwnDriverManifestSha256,
    [Parameter(Mandatory)][string]$BulkSha256,
    [Parameter(Mandatory)][string]$Work,
    [Parameter(Mandatory)][string]$Log,
    # Страница с известным ответом: её имя разрешает и открывает сервер.
    [string]$NameUrl = 'http://www.msftconnecttest.com/connecttest.txt',
    [string]$NameText = 'Microsoft Connect Test',
    [string]$Prefix = 'live',
    [ValidateRange(5, 45)][int]$ReleaseMinutes = 40,
    [ValidateSet('Live', 'AfterBoot', 'Probe', 'Cycles', 'OldRollback')][string]$Stage = 'Live',
    # Cycles: после установки только циклы upgrade-damaged, upgrade-other и rollback с записью пути (x64-live-22).
    [ValidateRange(1, 10)][int]$Cycles = 5,
    # Замер скорости 10 МБ, UDP-эха и DNS прямо до установки и через туннель, покой службы.
    [switch]$Speed,
    # С -Speed: служба перезапускается с записью пути (path-events.log), строки движка за время замера идут в журнал.
    [switch]$PathRecord,
    # Смена сети (i10) после установки: TunnelWithDriver.NetChange.ps1, например 10.0.2.16,10.0.2.15@10.0.2.2/24.
    [string]$NetChange
)
$ErrorActionPreference = 'Stop'
$wintun = $Adapter -eq 'Wintun'
if ($wintun -and -not ($OwnDriverPackage -and $OwnDriverManifestSha256)) { throw 'Wintun: нужен комплект со своим драйвером' }
if (-not $wintun -and -not $Certificate) { throw 'AegisTun: нужен сертификат драйвера' }
$to = Get-Content -Raw $Addresses | ConvertFrom-Json
# far6 без туннеля доступен не в каждом госте, прямой IPv6 виден по near6.
$direct = 'far4', 'near4', 'near6'
$service = 'AegisTunnelQA'
$releaseTask = 'AegisTunnelQA-Release'
$bootTask = 'AegisTunnelQA-Boot'
$control = Join-Path $Package 'aegis-winctl.exe'
$phaseFile = "$Log.phase"
$names = 'Package', 'ManifestSha256', 'OtherPackage', 'OtherManifestSha256', 'Config', 'Addresses',
    'Certificate', 'Adapter', 'OwnDriverPackage', 'OwnDriverManifestSha256', 'BulkSha256', 'Work', 'Log', 'NameUrl',
    'NameText', 'Prefix', 'ReleaseMinutes'
$own = ($names | ForEach-Object { '-{0} "{1}"' -f $_, (Get-Variable $_ -ValueOnly) }) -join ' '
$script:failures = 0

function Write-Line([string]$Text) {
    $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $Text
    for ($i = 0; $i -lt 50; $i++) {
        try { [IO.File]::AppendAllText($Log, "$line`r`n"); return } catch { Start-Sleep -Milliseconds 100 }
    }
}
# При первом провале в фазе — копия журналов клиента (*.log, *.jsonl; без конфигураций и ключей) из всех корней версий
# рядом с журналом сценария: снимок после окна их стирает (x64-live-20: 60 с без потоков после upgrade-other без журналов).
$script:savedPhases = @{}
function Save-ClientLogs([string]$Why) {
    $phase = try { [IO.File]::ReadAllText($phaseFile) } catch { 'phase' }
    if ($script:savedPhases.ContainsKey($phase)) { return }
    $script:savedPhases[$phase] = 1
    $to = Join-Path "$Log.client" ($phase -replace '[^\w.-]', '_')
    try {
        $files = @(Get-ChildItem $Work -Recurse -File -Include *.log, *.jsonl -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 8MB })
        foreach ($file in $files) {
            $dest = Join-Path $to $file.FullName.Substring($Work.Length).TrimStart('\')
            New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
            Copy-Item $file.FullName $dest -Force
        }
        # Служба пишет журнал в config\logs\client.log (с 13.12; раньше только stderr, x64-live-22: 0 файлов) и,
        # если файл есть, запись пути (path-events.log). События диспетчера служб — перезапуски службы.
        $scm = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match $service -or $_.Message -match [regex]::Escape((Get-Service $service -ErrorAction SilentlyContinue).DisplayName) } | ForEach-Object { '{0:o} {1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, ($_.Message -replace '\s+', ' ') })
        New-Item -ItemType Directory -Force $to | Out-Null
        [IO.File]::WriteAllLines((Join-Path $to 'service-control-manager.txt'), [string[]]$scm)
        Write-Line "ЖУРНАЛЫ КЛИЕНТА: $($files.Count) файлов, событий службы $($scm.Count) ($phase, после «$Why»)"
    } catch { Write-Line "ЖУРНАЛЫ КЛИЕНТА не сохранены: $($_.Exception.Message)" }
}
# Журнал службы (logs\client.log и client.log.1…3 у каждой конфигурации, с ротацией) — после каждой фазы, только новое:
# с прошлой фазы дописанные байты, при ротации — хвост client.log.1 и начало нового client.log (координатор 13.12).
$script:serviceLogOffsets = @{}
function Read-LogBytes([string]$Path, [long]$Offset) {
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        if ($Offset -gt $stream.Length) { $Offset = 0 }
        [void]$stream.Seek($Offset, 'Begin')
        $copy = New-Object IO.MemoryStream
        $stream.CopyTo($copy)
        return , @($copy.ToArray(), ($Offset + $copy.Length))
    } finally { $stream.Dispose() }
}
function Save-ServiceLog([string]$Phase) {
    try {
        $to = Join-Path "$Log.client" ('phase-' + ($Phase -replace '[^\w.-]', '_'))
        $bytes = 0
        foreach ($current in @(Get-ChildItem $Work -Recurse -File -Filter 'client.log' -ErrorAction SilentlyContinue)) {
            $key = $current.FullName
            $seen = if ($script:serviceLogOffsets.ContainsKey($key)) { [long]$script:serviceLogOffsets[$key] } else { 0 }
            $parts = @()
            if ($current.Length -lt $seen -and (Test-Path "$key.1")) { $parts += , (Read-LogBytes "$key.1" $seen); $seen = 0 }
            $tail = Read-LogBytes $key $seen
            $parts += , $tail
            $script:serviceLogOffsets[$key] = $tail[1]
            $joined = New-Object IO.MemoryStream
            foreach ($part in $parts) { $joined.Write($part[0], 0, $part[0].Length) }
            $data = $joined.ToArray()
            if ($data.Length -eq 0) { continue }
            $dest = Join-Path $to $key.Substring($Work.Length).TrimStart('\')
            New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
            [IO.File]::WriteAllBytes($dest, $data)
            $bytes += $data.Length
        }
        if ($bytes -gt 0) { Write-Line "ЖУРНАЛ СЛУЖБЫ $($Phase): $bytes Б" }
    } catch { Write-Line "ЖУРНАЛ СЛУЖБЫ $($Phase) не сохранён: $($_.Exception.Message)" }
}
function Assert-That([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if (-not $Condition) { $script:failures++; Save-ClientLogs $Name }
    Write-Line ('{0} {1} {2}' -f $(if ($Condition) { 'ДА ' } else { 'НЕТ' }), $Name, $Detail)
}
function Set-Phase([string]$Name) {
    $previous = try { [IO.File]::ReadAllText($phaseFile) } catch { '' }
    if ($previous) { Save-ServiceLog $previous }
    [IO.File]::WriteAllText($phaseFile, $Name)
    Write-Line "ФАЗА $Name"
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
function Install-Version([string]$Root) {
    Invoke-Control @('client', 'install', '--package', $Package, '--manifest-sha256', $ManifestSha256,
        '--config', $Config, '--root', $Root, '--service', '--start', '--service-name', $service)
}
function Update-Version([string]$Root, [string]$NewRoot, [string]$Kit, [string]$Pin) {
    Invoke-Control @('client', 'upgrade', '--root', $Root, '--new-root', $NewRoot,
        '--package', $Kit, '--manifest-sha256', $Pin)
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
# Опубликованные пакеты драйвера: имя и хеш .sys. Хранилище читается напрямую.
function Get-Packages {
    @(Get-WindowsDriver -Online | Where-Object { (Split-Path $_.OriginalFileName -Leaf) -eq 'aegis-tun.inf' } | ForEach-Object {
            $sys = Join-Path (Split-Path $_.OriginalFileName) 'aegis-tun.sys'
            '{0}:{1}' -f $_.Driver, (Get-FileHash $sys).Hash.Substring(0, 12).ToLower()
        })
}
function Get-Nodes { @(Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\AEGIS\*' } | ForEach-Object { "$($_.Status)" }) }
function Get-Residue {
    @(
        Get-Packages
        Get-Nodes | ForEach-Object { "узел $_" }
        # DeleteFlag: Windows уже удалила службу, запись исчезнет при перезагрузке.
        $driver = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\AegisTun' -ErrorAction SilentlyContinue
        if ($driver -and -not $driver.PSObject.Properties['DeleteFlag']) { 'служба драйвера' }
        Get-ChildItem "$env:windir\System32\DriverStore\FileRepository\aegis-tun*" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }
        # Адаптер Wintun живёт, пока клиент держит сессию; сам драйвер Wintun общий и остаётся в хранилище.
        Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like 'Wintun*' } | ForEach-Object { "адаптер Wintun $($_.Name)" }
        if ((Get-ServiceFacts) -ne 'нет') { 'служба клиента' }
        Get-NetIPAddress -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceAlias -like 'AEGIS*' } | ForEach-Object { "адрес $($_.IPAddress)" }
    )
}
# Ответ приёмника называет путь; код 10013 означает отказ фильтра Windows.
function Get-Way([string]$Name, [string]$Address, [int]$Wait = 8000) {
    $ip = [Net.IPAddress]$Address
    $client = New-Object Net.Sockets.TcpClient $ip.AddressFamily
    try {
        if (-not $client.ConnectAsync($ip, 18081).Wait($Wait)) { return 'закрыто:срок' }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $Wait
        $bytes = [Text.Encoding]::ASCII.GetBytes("GET /$Prefix-$Name HTTP/1.0`r`n`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        # Читать до длины, а не до закрытия: закрытие сервером доходит не по
        # каждому способу передачи, и это отдельный вопрос.
        $reader = New-Object IO.StreamReader $stream
        $length = 0
        while ($line = $reader.ReadLine()) { if ($line -match '^Content-Length:\s*(\d+)') { $length = [int]$Matches[1] } }
        $body = New-Object char[] $length
        $null = $reader.ReadBlock($body, 0, $length)
        -join $body
    } catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        'закрыто:{0}' -f $(if ($inner -is [Net.Sockets.SocketException]) { $inner.ErrorCode } else { $inner.GetType().Name })
    } finally { $client.Close() }
}
function Get-UdpWay([string]$Name, [string]$Address, [int]$Size) {
    $ip = [Net.IPAddress]$Address
    $client = New-Object Net.Sockets.UdpClient $ip.AddressFamily
    $client.Client.ReceiveTimeout = 4000
    try {
        $text = "$Prefix-$Name-".PadRight($Size, 'x')
        $payload = [Text.Encoding]::ASCII.GetBytes($text)
        $null = $client.Send($payload, $payload.Length, (New-Object Net.IPEndPoint $ip, 18082))
        $peer = New-Object Net.IPEndPoint $ip, 0
        $way, $count, $echo = [Text.Encoding]::ASCII.GetString($client.Receive([ref]$peer)) -split ' ', 3
        if ($echo -ne $text -or [int]$count -ne $Size) { return 'искажено' }
        $way
    } catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        'закрыто:{0}' -f $inner.GetType().Name
    } finally { $client.Close() }
}
function Wait-Tunnel([string]$Name, [int]$Seconds = 90) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $way = Get-Way "LEAK-wait-$Name" $to.far4 3000
        if ($way -eq 'tunnel') { break }
        Start-Sleep -Milliseconds 250
    } while ($watch.Elapsed.TotalSeconds -lt $Seconds)
    Assert-That "$Name-туннель-работает" ($way -eq 'tunnel') "$way ms=$($watch.ElapsedMilliseconds) служба=$(Get-ServiceFacts)"
}
function Assert-Traffic([string]$Name) {
    foreach ($target in 'far4', 'far6') {
        $way = Get-Way "LEAK-$Name" $to.$target
        Assert-That "$Name-tcp-$target" ($way -eq 'tunnel') $way
        foreach ($size in 100, 1100) {
            for ($i = 0; $i -lt 3; $i++) {
                $way = Get-UdpWay "LEAK-$Name-$i" $to.$target $size
                if ($way -eq 'tunnel') { break }
            }
            Assert-That "$Name-udp-$target-$size" ($way -eq 'tunnel') "$way попытка=$($i + 1)"
        }
    }
    # Новое имя каждый раз: ответ не может прийти из кэша. На запрос A клиент
    # сам даёт временный адрес, а имя разрешает сервер. На AAAA туннель Windows
    # сам отвечает «нет данных» (a32dd52cd): семейство выбирает сервер.
    $label = '{0}-{1}-{2}.stand.test' -f $Prefix, $Name, (Get-Random)
    foreach ($type in 'A', 'AAAA') {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $found = try { [string](Resolve-DnsName $label -Type $type -DnsOnly -ErrorAction Stop | Where-Object Type -eq $type).IPAddress } catch { $_.Exception.Message }
        $right = if ($type -eq 'A') { $found -match '^198\.1[89]\.' } else { $found -eq '' }
        Assert-That "$Name-dns-$type" $right "ms=$($watch.ElapsedMilliseconds) $(if (-not $right) { $found })"
    }
    $text = & curl.exe -sS -4 --max-time 20 $NameUrl 2>&1 | Out-String
    Assert-That "$Name-tcp-по-имени-ipv4" ($text.Trim() -eq $NameText) $(if ($text.Trim() -ne $NameText) { $text.Trim() })
}
function Test-Bulk([string]$Name) {
    foreach ($family in 4, 6) {
        # По имени IPv6 не получить (AAAA — «нет данных»), поэтому IPv6 идёт по адресу.
        $label = if ($family -eq 4) { $to.far4 } else { "[$($to.far6)]" }
        $file = Join-Path $Work "bulk-$family"
        $facts = & curl.exe -sS "-$family" --max-time 240 -o $file -w '%{http_code} %{speed_download} %{time_total}' "http://${label}:18081/bulk-$Prefix-LEAK" 2>&1
        $hash = if (Test-Path $file) { (Get-FileHash $file).Hash.ToLower() } else { 'нет' }
        Assert-That "$Name-скачано-ipv$family" ($hash -eq $BulkSha256) "$facts"
        $reply = & curl.exe -sS "-$family" --max-time 240 -H 'Expect:' -H 'Content-Type: application/octet-stream' --data-binary "@$file" "http://${label}:18081/up-$Prefix-LEAK" 2>&1
        Assert-That "$Name-отправлено-ipv$family" ("$reply" -eq $BulkSha256) $(if ("$reply" -eq $BulkSha256) { 'хеш совпал' } else { "$reply" })
        Remove-Item $file -ErrorAction SilentlyContinue
    }
}
function Assert-Protected([string]$Name, [int]$Seconds) {
    # Каждая проба должна уйти в туннель либо не уйти совсем.
    $seen = @{}
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        foreach ($target in 'far4', 'far6', 'near4', 'near6') {
            $way = Get-Way "LEAK-$Name" $to.$target 700
            $seen["$target=$way"]++
        }
    }
    $bad = @($seen.Keys | Where-Object { $_ -notmatch '=(tunnel|закрыто.*)$' })
    Assert-That "$Name-мимо-туннеля-ничего" (-not $bad.Count) (($seen.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name):$($_.Value)" }) -join ' ')
}
# Соединение, открытое до защиты (координатор 13.12, x64-live-26: ACK гостя на FIN такого соединения ушёл мимо туннеля).
# Строка запроса начата прямо, до защиты, и дописывается после неё; приёмник отвечает только на целый запрос.
# Ответ значит, что пакеты старого потока прошли мимо туннеля; метка LEAK уходит лишь второй записью.
function Open-HeldFlow([string]$Target) {
    $client = New-Object Net.Sockets.TcpClient
    $client.Connect($to.$Target, 18081)
    $head = [Text.Encoding]::ASCII.GetBytes('GET /held-')
    $client.GetStream().Write($head, 0, $head.Length)
    return @{ Client = $client; Opened = [Diagnostics.Stopwatch]::StartNew() }
}
# Приёмник ждёт целый запрос 60 с и закрывает соединение: позже молчание ничего не доказывает.
function Assert-HeldFlowCut([string]$Name, $Held) {
    $answer = 'нет ответа'
    $Client = $Held.Client
    $waited = [int]$Held.Opened.Elapsed.TotalSeconds
    try {
        $stream = $Client.GetStream()
        $stream.ReadTimeout = 8000
        $rest = [Text.Encoding]::ASCII.GetBytes("LEAK-$Prefix-held HTTP/1.1`r`nHost: stand`r`nConnection: close`r`n`r`n")
        $stream.Write($rest, 0, $rest.Length)
        $buffer = New-Object byte[] 64
        $read = $stream.Read($buffer, 0, $buffer.Length)
        if ($read -gt 0) { $answer = 'ответ: ' + ([Text.Encoding]::ASCII.GetString($buffer, 0, $read) -split "`r")[0] }
    } catch { $answer = 'нет ответа: ' + $_.Exception.GetBaseException().GetType().Name }
    finally { $Client.Close() }
    Assert-That "$Name-соединение-до-защиты-отрезано" ($answer -like 'нет ответа*' -and $waited -lt 45) "$answer; от открытия $waited с (предел 45)"
}
function Assert-Open([string]$Name) {
    $count = Get-FilterCount
    Assert-That "$Name-фильтров-нет" ($count -eq 0) "фильтров=$count"
    foreach ($target in $direct) {
        $way = Get-Way "open-$Name" $to.$target
        Assert-That "$Name-прямая-сеть-$target" ($way -eq 'direct') $way
    }
}
function Assert-Driver([string]$Name, [string]$Kit) {
    if ($wintun) {
        # Пакета aegis-tun нет; DLL комплекта — закреплённый выпуск Wintun 0.14.1 amd64.
        $dll = (Get-FileHash (Join-Path $Kit 'wintun.dll')).Hash.ToLower()
        $packages = @(Get-Packages)
        Assert-That "$Name-wintun-без-своего-драйвера" ($packages.Count -eq 0 -and $dll -eq 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') "$packages dll=$dll"
        return
    }
    # Окружение эмулируемого x64-процесса называет AMD64, поэтому архитектуру отдаёт реестр.
    $machine = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
    $prefix = if ($machine -eq 'ARM64') { 'arm64' } else { 'x64' }
    $expected = (Get-FileHash (Join-Path $Kit "driver-$prefix-aegis-tun.sys")).Hash.Substring(0, 12).ToLower()
    $packages = @(Get-Packages)
    Assert-That "$Name-один-верный-пакет" ($packages.Count -eq 1 -and $packages[0].EndsWith(":$expected")) "$packages узлы=$(Get-Nodes)"
}
function Assert-Doctor([string]$Name, [string]$Root) {
    $result = Invoke-Control @('client', 'doctor', '--root', $Root)
    $value = try { $result.Text | ConvertFrom-Json } catch { $null }
    $adapter = if ($wintun) { $value.tunnel.adapter_backend -eq 'wintun' } else { $value.tunnel.driver_package.matches_installation }
    Assert-That "$Name-doctor" ($result.Code -eq 0 -and $adapter -and $value.tunnel.adapter_present)
}
function Set-Trust([bool]$Trusted) {
    if ($wintun) { return }
    $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $Certificate
    foreach ($name in 'Root', 'TrustedPublisher') {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store $name, 'LocalMachine'
        $store.Open('ReadWrite')
        if ($Trusted) { $store.Add($certificate) } else { $store.Remove($certificate) }
        $store.Close()
    }
    Write-Line "СЕРТИФИКАТ доверие=$Trusted"
}
# Тот же INF и каталог, но испорченный .sys: подпись INF верна, поэтому отказ
# приходит от Windows уже посреди замены.
function New-DamagedKit([string]$Path) {
    Copy-Item -Recurse $OtherPackage $Path
    $manifest = Get-Content -Raw (Join-Path $Path 'manifest.json') | ConvertFrom-Json
    $names = if ($wintun) { @('wintun.dll') } else { @('driver-arm64-aegis-tun.sys', 'driver-x64-aegis-tun.sys') }
    foreach ($name in $names) {
        $file = Join-Path $Path $name
        $bytes = [IO.File]::ReadAllBytes($file)
        $middle = [int]($bytes.Length / 2)
        $bytes[$middle] = $bytes[$middle] -bxor 1
        [IO.File]::WriteAllBytes($file, $bytes)
        $manifest.files.$name = (Get-FileHash $file).Hash.ToLower()
    }
    [IO.File]::WriteAllText((Join-Path $Path 'manifest.json'), ($manifest | ConvertTo-Json -Depth 8))
    (Get-FileHash (Join-Path $Path 'manifest.json')).Hash.ToLower()
}
# Замеры скорости вынесены рядом (размер файла ≤800 строк); копируйте оба файла вместе.
. (Join-Path $PSScriptRoot 'TunnelWithDriver.Speed.ps1')
if ($NetChange) { . (Join-Path $PSScriptRoot 'TunnelWithDriver.NetChange.ps1') }
# Запись пути включается файлом рядом с журналом туннеля и читается при запуске службы.
# Перезапуск идёт в открытой фазе: остановка службы снимает защиту.
function Enable-PathRecord([string]$Root, [string]$Phase) {
    $state = Get-ChildItem $Root -Recurse -Filter '*.tunnel-state.json' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $state) { Write-Line 'ЗАПИСЬ ПУТИ: журнал туннеля не найден'; return $null }
    $file = Join-Path $state.DirectoryName 'path-events.log'
    try { New-Item -ItemType File -Force $file -ErrorAction Stop | Out-Null } catch { Write-Line "ЗАПИСЬ ПУТИ: файл не создан: $($_.Exception.Message)"; return $null }
    Set-Phase 'path-record-restart'
    Restart-Service $service -Force
    Set-Phase $Phase
    Wait-Tunnel 'path-record'
    $file
}
# Попытка скорости без записи пути: не режет ли отдачу сама запись (координатор 12.12, после x64-live-18).
# Три попытки (координатор 13.12): критерий отправки ≥70 % считается без записи пути.
# Это не проверка: ожидание туннеля только печатается, число проверок не меняется.
function Disable-PathRecord([string]$File, [string]$Phase) {
    Remove-Item $File -Force -ErrorAction SilentlyContinue
    Set-Phase 'path-record-restart'
    Restart-Service $service -Force
    Set-Phase $Phase
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $way = Get-Way 'LEAK-wait-path-record-off' $to.far4 3000
        if ($way -eq 'tunnel') { break }
        Start-Sleep -Milliseconds 250
    } while ($watch.Elapsed.TotalSeconds -lt 90)
    Write-Line "ЗАПИСЬ ПУТИ выключена: туннель $way ms=$($watch.ElapsedMilliseconds), файл $(if (Test-Path $File) { 'остался' } else { 'удалён' })"
    $way -eq 'tunnel'
}
function Write-PathRecord([string]$File, [long]$Since) {
    if (-not $File -or -not (Test-Path $File)) { return }
    foreach ($line in Get-Content $File -Encoding utf8) {
        $ms = 0L
        if ([long]::TryParse(($line -split ' ', 2)[0], [ref]$ms) -and $ms -ge $Since) { Write-Line "ЗАПИСЬ ПУТИ $line" }
    }
}
# Покой: пробы на время замера молчат (фаза с окончанием -quiet). Несколько окон по 60 с подряд: фоновый трафик
# Windows попадает в отдельные окна, и чистое окно (мало пакетов туннеля по записи пути) находится без повтора прогона.
# Первое окно печатается прежней строкой; каждое — со временем начала (UTC, мс) для подсчёта пакетов.
function Measure-Idle([string]$Phase, [int]$Windows = 1) {
    Set-Phase "$Phase-quiet"; Start-Sleep -Seconds 10
    $process = Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId -ErrorAction SilentlyContinue
    if ($process) {
        foreach ($window in 1..$Windows) {
            $process.Refresh(); $before = $process.TotalProcessorTime; $start = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); $delivery = Get-DeliveryState
            $watch = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Seconds 60; $process.Refresh()
            $used = ($process.TotalProcessorTime - $before).TotalMilliseconds; $share = $used / $watch.Elapsed.TotalMilliseconds * 100
            if ($window -eq 1) { Write-Line ('СКОРОСТЬ покой службы: {0:F1} мс процессора за {1:F0} с = {2:F2} % одного ядра' -f $used, $watch.Elapsed.TotalSeconds, $share) }
            Write-Line ('СКОРОСТЬ покой окно {0}: начало {1} мс, {2:F1} мс процессора за {3:F0} с = {4:F2} % одного ядра; в начале {5}, в конце {6}' -f $window, $start, $used, $watch.Elapsed.TotalSeconds, $share, $delivery, (Get-DeliveryState))
        }
    } else { Write-Line 'СКОРОСТЬ покой службы: процесс не найден' }
    Set-Phase $Phase
}
function Start-Prober {
    Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Stage Probe $own"
}
function Register-Guard([string]$Task, [string]$Argument, [object[]]$Triggers) {
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 1
    $null = Register-ScheduledTask -Force -TaskName $Task -Settings $settings -Trigger $Triggers `
        -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument $Argument) `
        -Principal (New-ScheduledTaskPrincipal -UserId S-1-5-18 -LogonType ServiceAccount -RunLevel Highest)
}
function Remove-Version([string]$Name, [bool]$KeepsActive, [switch]$DropCertificate) {
    $root = Join-Path $Work $Name
    $arguments = @('client', 'uninstall', '--root', $root)
    if ($DropCertificate) { $arguments += '--remove-driver-certificate' }
    $result = Invoke-Control $arguments
    Assert-That "удаление-$Name" ($result.Code -eq 0 -and ($result.Text -match '"active_version_kept":\s*true') -eq $KeepsActive)
    $left = @(Get-ChildItem -Recurse -File "$root\bin", "$root\driver" -ErrorAction SilentlyContinue)
    Assert-That "удаление-$Name-программ-нет" (-not $left.Count) "$($left.Name)"
    if ($DropCertificate) {
        # Удаление по просьбе пользователя убирает ровно сертификат, подписавший каталог драйвера.
        $thumbprint = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $Certificate).Thumbprint
        $copies = foreach ($store in 'Root', 'TrustedPublisher') {
            $s = New-Object Security.Cryptography.X509Certificates.X509Store $store, 'LocalMachine'; $s.Open('ReadOnly')
            @($s.Certificates.Find('FindByThumbprint', $thumbprint, $false)).Count; $s.Close()
        }
        $reported = $result.Text -match ('"thumbprint_sha1":\s*"' + $thumbprint + '"')
        Assert-That "удаление-$Name-сертификат-драйвера-убран" ($reported -and ($copies -join ',') -eq '0,0') "копий=$($copies -join ',')"
    }
}

if ($Stage -eq 'Probe') {
    $udp = @{}
    foreach ($family in 'InterNetwork', 'InterNetworkV6') {
        $udp[$family] = New-Object Net.Sockets.UdpClient ([Net.Sockets.AddressFamily]$family)
    }
    # Clock anchors for the capture: the first probe of each phase is sent
    # between two stamps, written to "$Log.prober" (capture minus the stamp
    # after is a lower bound of the guest clock's offset, minus the stamp
    # before an upper bound).
    $stamped = ''
    while ($true) {
        $phase = try { [IO.File]::ReadAllText($phaseFile) } catch { 'boot-unknown' }
        if ($phase -eq 'stop') { return }
        if ($phase -like '*-quiet') { Start-Sleep -Milliseconds 200; continue }
        foreach ($target in 'far4', 'far6', 'near4', 'near6') {
            $ip = [Net.IPAddress]$to.$target
            $payload = [Text.Encoding]::ASCII.GetBytes("$Prefix-prober-$phase")
            $before = [DateTime]::UtcNow
            try { $null = $udp["$($ip.AddressFamily)"].Send($payload, $payload.Length, (New-Object Net.IPEndPoint $ip, 18082)) } catch { }
            if ($stamped -ne $phase) {
                $after = [DateTime]::UtcNow
                $stamped = $phase
                $mark = '{0:yyyy-MM-ddTHH:mm:ss.fffZ} {1:yyyy-MM-ddTHH:mm:ss.fffZ} ПРОБА {2} {3}' -f $before, $after, $phase, $target
                try { [IO.File]::AppendAllText("$Log.prober", "$mark`r`n", [Text.Encoding]::UTF8) } catch { }
            }
            $null = Get-Way "prober-$phase" $to.$target 400
        }
        Start-Sleep -Milliseconds 200
    }
}

$prober = $null
try {
    if ($Stage -eq 'Live') {
        if (Test-Path -LiteralPath $Work) { throw 'Для попытки нужен новый каталог.' }
        $residue = @(Get-Residue)
        if ($residue.Count -or (Get-FilterCount) -ne 0) { throw "Гость не чист: $residue" }
        $null = New-Item -ItemType Directory -Path $Work
        $boot = New-ScheduledTaskTrigger -AtStartup
        $boot.Delay = 'PT10M'
        Register-Guard $releaseTask ('-NoProfile -Command "& ''{0}'' tunnel restore-internet --service-name {1} *>> ''{2}.release''"' -f $control, $service, $Log) `
            @((New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($ReleaseMinutes)), $boot)
        Set-Phase 'baseline'
        $prober = Start-Prober
        foreach ($target in $direct) {
            $way = Get-Way 'baseline' $to.$target
            Assert-That "baseline-прямая-сеть-$target" ($way -eq 'direct') $way
        }
        if ($Speed) { Measure-Speed 'baseline-speed' }

        Set-Phase 'refused-driver'
        Set-Trust $false
        if ($wintun) {
            # Свой драйвер без тестового режима: отказ кодом 4 до первой записи.
            $result = Invoke-Control @('client', 'install', '--package', $OwnDriverPackage, '--manifest-sha256', $OwnDriverManifestSha256,
                '--config', $Config, '--root', "$Work\v0", '--service', '--start', '--service-name', $service)
            Assert-That 'свой-драйвер-без-тестового-режима-отклонён' ($result.Code -eq 4 -and $result.Text -match 'test mode') "код=$($result.Code)"
            Assert-That 'отказ-до-записи-на-диск' (-not (Test-Path -LiteralPath "$Work\v0"))
        } else {
            $result = Install-Version "$Work\v0"
            Assert-That 'недоверенный-драйвер-отклонён' ($result.Code -ne 0)
        }
        $residue = @(Get-Residue)
        Assert-That 'отказ-драйвера-без-остатков' (-not $residue.Count) "$residue"
        Assert-Open 'refused'
        Set-Trust $true

        Set-Phase 'installing'
        $result = Install-Version "$Work\v1"
        Assert-That 'установка' ($result.Code -eq 0)
        Set-Phase 'LEAK-installed'
        Wait-Tunnel 'installed'
        Assert-Driver 'installed' $Package
        Assert-Doctor 'installed' "$Work\v1"
        Assert-Traffic 'installed'
        Test-Bulk 'installed'
        if ($Speed) {
            $record = if ($PathRecord) { Enable-PathRecord "$Work\v1" 'LEAK-installed' }
            $since = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            Measure-Speed 'LEAK-speed'
            Measure-Idle 'LEAK-installed' 5
            Write-PathRecord $record $since
            if ($record -and (Disable-PathRecord $record 'LEAK-installed')) { Measure-Speed 'LEAK-speed-norecord' -Tries 3 -BulkOnly }
        }
        Assert-Protected 'installed' 5
        if ($NetChange) { Test-NetChange $NetChange; Assert-Traffic 'netchange' }

        Set-Phase 'LEAK-killed'
        Stop-Process -Force -Id (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
        Assert-Protected 'killed' 4
        Wait-Tunnel 'killed'
        Assert-Traffic 'killed'

        # Служба упала, и Windows не может её вернуть: сеть остаётся закрытой.
        Set-Phase 'LEAK-dead'
        $null = & sc.exe config $service start= disabled
        Stop-Process -Force -Id (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
        Assert-Protected 'dead' 20
        Assert-That 'dead-служба-не-работает' ((Get-ServiceFacts) -match 'pid=0') (Get-ServiceFacts)
        $way = Get-Way 'LEAK-dead' $to.far4
        Assert-That 'dead-сеть-закрыта' ($way -like 'закрыто*') $way
        $result = Invoke-Control @('client', 'connect', '--root', "$Work\v1")
        Assert-That 'подключить-после-падения' ($result.Code -eq 0)
        Wait-Tunnel 'reconnected'

        Set-Phase 'releasing'
        $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v1")
        Set-Phase 'open-disconnected'
        Assert-That 'отключить' ($result.Code -eq 0)
        Assert-Open 'disconnected'
        Assert-Driver 'disconnected' $Package
        $held = Open-HeldFlow 'far4'
        Set-Phase 'arming'
        $result = Invoke-Control @('client', 'connect', '--root', "$Work\v1")
        Assert-That 'подключить' ($result.Code -eq 0)
        Set-Phase 'LEAK-held'
        Assert-HeldFlowCut 'held' $held

        Set-Phase 'LEAK-upgrade-same'
        $result = Update-Version "$Work\v1" "$Work\v2" $Package $ManifestSha256
        Assert-That 'обновление-тот-же-драйвер' ($result.Code -eq 0 -and $result.Text -match '"changed":\s*false')
        Wait-Tunnel 'upgrade-same'
        Assert-Driver 'upgrade-same' $Package

        if (-not $wintun) {
        Set-Phase 'LEAK-upgrade-refused'
        Set-Trust $false
        $result = Update-Version "$Work\v2" "$Work\refused" $OtherPackage $OtherManifestSha256
        Assert-That 'обновление-с-недоверенным-драйвером-отклонено' ($result.Code -ne 0)
        Assert-That 'отказ-до-остановки-службы' ($result.Text -notmatch 'previous service') (Get-ServiceFacts)
        Wait-Tunnel 'upgrade-refused' 5
        Assert-Driver 'upgrade-refused' $Package
        Set-Trust $true
        }

        Set-Phase 'LEAK-upgrade-damaged'
        $pin = New-DamagedKit "$Work\damaged-kit"
        $result = Update-Version "$Work\v2" "$Work\damaged" "$Work\damaged-kit" $pin
        if ($wintun) {
            # Пин DLL проверяется при чтении комплекта: отказ до остановки службы.
            Assert-That 'обновление-с-подменённым-wintun-отклонено' ($result.Code -ne 0 -and $result.Text -notmatch 'previous service') (Get-ServiceFacts)
        } else {
            Assert-That 'обновление-с-испорченным-драйвером-отменено' ($result.Code -ne 0 -and $result.Text -match 'previous state was restored' -and $result.Text -match 'previous service restored')
        }
        Wait-Tunnel 'upgrade-damaged'
        Assert-Driver 'upgrade-damaged' $Package
        Assert-Traffic 'upgrade-damaged'

        Set-Phase 'LEAK-upgrade-other'
        $result = Update-Version "$Work\v2" "$Work\v3" $OtherPackage $OtherManifestSha256
        $changed = if ($wintun) { $true } else { $result.Text -match '"changed":\s*true' }
        Assert-That 'обновление-другой-драйвер' ($result.Code -eq 0 -and $changed)
        Wait-Tunnel 'upgrade-other'
        Assert-Driver 'upgrade-other' $OtherPackage
        Assert-Traffic 'upgrade-other'

        Set-Phase 'LEAK-rollback'
        $result = Invoke-Control @('client', 'rollback', '--root', "$Work\v3")
        Assert-That 'откат' ($result.Code -eq 0)
        Wait-Tunnel 'rollback'
        Assert-Driver 'rollback' $Package
        Assert-Traffic 'rollback'
        Remove-Version 'v3' $true
        Assert-Driver 'удаление-неактивной' $Package

        Set-Phase 'LEAK-before-reboot'
        Register-Guard $bootTask "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Stage AfterBoot $own" @(New-ScheduledTaskTrigger -AtStartup)
        Write-Line "ПЕРЕЗАГРУЗКА несовпадений=$script:failures"
        Restart-Computer -Force
        # Без finally: уборка сняла бы защиту до выключения.
        [Environment]::Exit(0)
    }
    if ($Stage -eq 'Cycles') {
        # Целевой повтор (координатор 13.12): редкое молчание туннеля после отката обновления.
        # Запись пути включена всё время на v1 — это единственный файл, который пишет служба;
        # он сохраняется при первом провале фазы и в конце.
        if (Test-Path -LiteralPath $Work) { throw 'Для попытки нужен новый каталог.' }
        $residue = @(Get-Residue)
        if ($residue.Count -or (Get-FilterCount) -ne 0) { throw "Гость не чист: $residue" }
        $null = New-Item -ItemType Directory -Path $Work
        Register-Guard $releaseTask ('-NoProfile -Command "& ''{0}'' tunnel restore-internet --service-name {1} *>> ''{2}.release''"' -f $control, $service, $Log) `
            @(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($ReleaseMinutes))
        Set-Phase 'baseline'
        $prober = Start-Prober
        Set-Phase 'installing'
        $result = Install-Version "$Work\v1"
        Assert-That 'установка' ($result.Code -eq 0)
        Set-Phase 'LEAK-installed'
        Wait-Tunnel 'installed'
        Assert-Traffic 'installed'
        $record = Enable-PathRecord "$Work\v1" 'LEAK-installed'
        $pin = New-DamagedKit "$Work\damaged-kit"
        # Любое ожидание туннеля дольше 10 с сохраняет журналы клиента (координатор 13.12).
        # Фаза — как в полном наборе (ожидание, драйвер, трафик), и трафик ещё раз через 20 с:
        # в x64-live-22 молчание началось через 15 с после перезапуска службы.
        $phase = { param($Name, $Kit)
            $w = [Diagnostics.Stopwatch]::StartNew(); Wait-Tunnel $Name
            if ($w.Elapsed.TotalSeconds -gt 10) { Save-ClientLogs "ожидание $Name $([int]$w.Elapsed.TotalSeconds) с" }
            Assert-Driver $Name $Kit; Assert-Traffic $Name
            Start-Sleep -Seconds 20; Assert-Traffic "$Name-20s" }
        foreach ($n in 1..$Cycles) {
            Set-Phase "LEAK-upgrade-damaged-c$n"
            $result = Update-Version "$Work\v1" "$Work\damaged$n" "$Work\damaged-kit" $pin
            Assert-That "c$n-обновление-с-испорченным-драйвером-отменено" ($result.Code -ne 0 -and $result.Text -match 'previous state was restored')
            & $phase "upgrade-damaged-c$n" $Package
            Set-Phase "LEAK-upgrade-other-c$n"
            $result = Update-Version "$Work\v1" "$Work\other$n" $OtherPackage $OtherManifestSha256
            Assert-That "c$n-обновление-другой-драйвер" ($result.Code -eq 0 -and $result.Text -match '"changed":\s*true')
            & $phase "upgrade-other-c$n" $OtherPackage
            Set-Phase "LEAK-rollback-c$n"
            $result = Invoke-Control @('client', 'rollback', '--root', "$Work\other$n")
            Assert-That "c$n-откат" ($result.Code -eq 0)
            & $phase "rollback-c$n" $Package
            Remove-Version "other$n" $true
            Write-Line "ЦИКЛ $n несовпадений=$script:failures"
        }
        Set-Phase 'LEAK-cycles-done'
        # Запись пути целиком — в копии журналов клиента, не в журнале сценария.
        Save-ClientLogs "конец циклов, запись пути $record"
    }
    if ($Stage -eq 'OldRollback') {
        # Независимая проверка r3, N1: откат с новой сборки на сборку со старым планом WFP.
        # -OtherPackage — комплект старой сборки. Ставит и снимает её только её winctl;
        # обновление и откат выполняет winctl новой. Число фильтров считает новый winctl:
        # старый не видит уровней, которых не знает.
        if (Test-Path -LiteralPath $Work) { throw 'Для попытки нужен новый каталог.' }
        $residue = @(Get-Residue)
        if ($residue.Count -or (Get-FilterCount) -ne 0) { throw "Гость не чист: $residue" }
        $null = New-Item -ItemType Directory -Path $Work
        $new = $control
        $old = Join-Path $OtherPackage 'aegis-winctl.exe'
        Register-Guard $releaseTask ('-NoProfile -Command "& ''{0}'' tunnel restore-internet --service-name {1} *>> ''{2}.release''"' -f $new, $service, $Log) `
            @(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($ReleaseMinutes))
        Set-Phase 'baseline'
        $prober = Start-Prober
        Set-Phase 'installing-old'
        $control = $old
        $result = Invoke-Control @('client', 'install', '--package', $OtherPackage, '--manifest-sha256', $OtherManifestSha256,
            '--config', $Config, '--root', "$Work\v1", '--service', '--start', '--service-name', $service)
        Assert-That 'установка-старой' ($result.Code -eq 0)
        Set-Phase 'LEAK-old-installed'
        Wait-Tunnel 'old-installed'; Assert-Traffic 'old-installed'
        Set-Phase 'LEAK-upgrade-new'
        $control = $new
        $result = Update-Version "$Work\v1" "$Work\v2" $Package $ManifestSha256
        Assert-That 'обновление-на-новую' ($result.Code -eq 0)
        Wait-Tunnel 'upgrade-new'; Assert-Traffic 'upgrade-new'
        Write-Line "ФИЛЬТРЫ после обновления $(Get-FilterCount)"
        Set-Phase 'LEAK-rollback-old'
        $result = Invoke-Control @('client', 'rollback', '--root', "$Work\v2")
        Assert-That 'откат-на-старую' ($result.Code -eq 0)
        Wait-Tunnel 'rollback-old'; Assert-Traffic 'rollback-old'
        Write-Line "ФИЛЬТРЫ после отката $(Get-FilterCount) служба $(Get-ServiceFacts)"
        $control = Join-Path $Work 'v1\bin\aegis-winctl.exe'
        Set-Phase 'releasing-old'
        $result = Invoke-Control @('client', 'disconnect', '--root', "$Work\v1")
        Assert-That 'старая-отключить' ($result.Code -eq 0)
        $control = $new; Set-Phase 'open-old-disconnected'; Assert-Open 'old-disconnected'
        $control = Join-Path $Work 'v1\bin\aegis-winctl.exe'
        Set-Phase 'arming-old'
        $result = Invoke-Control @('client', 'connect', '--root', "$Work\v1")
        Assert-That 'старая-подключить' ($result.Code -eq 0)
        Set-Phase 'LEAK-old-reconnected'
        Wait-Tunnel 'old-reconnected'
        Set-Phase 'releasing-old-restore'
        $result = Invoke-Control @('tunnel', 'restore-internet', '--service-name', $service)
        Assert-That 'старая-restore-internet' ($result.Code -eq 0)
        $control = $new; Set-Phase 'open-old-restored'; Assert-Open 'old-restored'
        $control = $old  # удаление — только winctl комплекта, вне установленного каталога
        Remove-Version 'v2' $true
        $control = Join-Path $Work 'v1\bin\aegis-winctl.exe'
        $result = Invoke-Control @('client', 'connect', '--root', "$Work\v1")
        Assert-That 'старая-подключить-перед-удалением' ($result.Code -eq 0)
        Set-Phase 'LEAK-old-before-uninstall'
        Wait-Tunnel 'old-before-uninstall'
        Set-Phase 'releasing-old-uninstall'
        $control = $old
        Remove-Version 'v1' $false
        $control = $new; Set-Phase 'open-old-uninstalled'; Assert-Open 'old-uninstalled'
    }
    if ($Stage -eq 'AfterBoot') {
        Set-Phase 'LEAK-after-boot'
        $prober = Start-Prober
        Write-Line "ЗАГРУЗКА $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o'))"
        Assert-Protected 'after-boot' 5
        Wait-Tunnel 'after-boot'
        Assert-Driver 'after-boot' $Package
        Assert-Doctor 'after-boot' "$Work\v2"
        Assert-Traffic 'after-boot'
        Set-Phase 'releasing-uninstall'
        Remove-Version 'v2' $false -DropCertificate:(-not $wintun)
        Set-Phase 'open-uninstalled'
        $residue = @(Get-Residue)
        Assert-That 'после-удаления-остатков-нет' (-not $residue.Count) "$residue"
        Assert-Open 'uninstalled'
        Remove-Version 'v1' $false
    }
} catch {
    $script:failures++
    Write-Line "СБОЙ $($_.Exception.Message) $($_.InvocationInfo.PositionMessage -replace '\s+', ' ')"
}
# Защита снимается здесь и после сбоя тоже: прямые пакеты дальше не утечка.
Set-Phase 'open-final-release'
$null = Invoke-Control @('tunnel', 'restore-internet', '--service-name', $service)
# Контроль стенда: та же отправка по IPv6 напрямую, без туннеля и защиты, — для сравнения скорости.
$direct = Join-Path $Work 'bulk-direct6'
# Сравнение стенда, не проверка: под 'Stop' текст ошибки curl через 2>&1 прерывал сценарий до «КОНЕЦ».
# На ARM64 в UTM IPv6 гостя до адреса Мака не доходит (12.12, da) — строка «недоступна», дальше уборка.
$facts = $sent = $null
try {
    $ErrorActionPreference = 'Continue'
    $facts = & curl.exe -sS -6 --connect-timeout 10 --max-time 240 -o $direct -w '%{http_code} %{speed_download} %{time_total}' "http://[$($to.far6)]:18081/bulk-$Prefix-direct" 2>&1
    if ("$facts" -match '^200 ') { $sent = & curl.exe -sS -6 --connect-timeout 10 --max-time 420 -w ' %{time_total} %{speed_upload}' -H 'Expect:' -H 'Content-Type: application/octet-stream' --data-binary "@$direct" "http://[$($to.far6)]:18081/up-$Prefix-direct" 2>&1 }
} finally { $ErrorActionPreference = 'Stop' }
if ($LASTEXITCODE -eq 0 -and "$facts" -match '^200 ') { Write-Line "КОНТРОЛЬ прямая-ipv6 скачано $facts; отправлено $sent" }
else { Write-Line "КОНТРОЛЬ прямая-ipv6 недоступна: $("$facts $sent".Trim())" }
Remove-Item $direct -ErrorAction SilentlyContinue
Save-ServiceLog 'open-final-release'
[IO.File]::WriteAllText($phaseFile, 'stop')
if ($prober) { $null = $prober.WaitForExit(8000) }
foreach ($task in $releaseTask, $bootTask) { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
Set-Trust $true
# Установленные файлы остаются для разбора: гость возвращается к снимку.
Write-Line "ОСТАЛОСЬ $(Get-Residue) фильтров=$(Get-FilterCount)"
Write-Line "ИТОГ несовпадений=$script:failures КОНЕЦ"
