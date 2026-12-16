# Замеры скорости для Test-TunnelWithDriver.ps1: подключается точкой из него и работает в его области,
# поэтому видит $to, $Prefix и Write-Line сценария. Отдельно не запускается.
# Замеры пишутся строками СКОРОСТЬ и в число проверок не входят.
function Measure-Down([Net.IPAddress]$Ip, [string]$Name, [int]$Size) {
    $client = New-Object Net.Sockets.TcpClient $Ip.AddressFamily
    try {
        $client.Connect($Ip, 18081); $stream = $client.GetStream(); $stream.ReadTimeout = 60000
        $bytes = [Text.Encoding]::ASCII.GetBytes("GET /$Prefix-$Name/bulk HTTP/1.0`r`n`r`n"); $stream.Write($bytes, 0, $bytes.Length)
        $buffer = New-Object byte[] 262144; $got = 0; $head = $true; $watch = [Diagnostics.Stopwatch]::StartNew()
        while ($got -lt $Size) {
            $count = $stream.Read($buffer, 0, $buffer.Length); if ($count -le 0) { break }
            if ($head) {
                $end = [Text.Encoding]::ASCII.GetString($buffer, 0, $count).IndexOf("`r`n`r`n")
                if ($end -ge 0) { $head = $false; $got += $count - ($end + 4); $watch.Restart() }
            } else { $got += $count }
        }
        if ($got -lt $Size) { return "вниз обрыв на $got байт" }
        '{0:F1} МБ/с вниз ({1:F2} с)' -f ($Size / 1MB / $watch.Elapsed.TotalSeconds), $watch.Elapsed.TotalSeconds
    } finally { $client.Close() }
}
function Measure-Up([Net.IPAddress]$Ip, [string]$Name, [int]$Size) {
    $client = New-Object Net.Sockets.TcpClient $Ip.AddressFamily
    try {
        $client.Connect($Ip, 18081); $stream = $client.GetStream(); $stream.ReadTimeout = 60000
        $bytes = [Text.Encoding]::ASCII.GetBytes("POST /up HTTP/1.0`r`nX-Phase: $Prefix-$Name`r`nContent-Length: $Size`r`n`r`n"); $stream.Write($bytes, 0, $bytes.Length)
        $buffer = New-Object byte[] 262144; (New-Object Random 7).NextBytes($buffer); $sent = 0; $watch = [Diagnostics.Stopwatch]::StartNew()
        while ($sent -lt $Size) { $count = [Math]::Min($buffer.Length, $Size - $sent); $stream.Write($buffer, 0, $count); $sent += $count }
        $reply = New-Object byte[] 512; $text = ''
        while (($count = $stream.Read($reply, 0, 512)) -gt 0) { $text += [Text.Encoding]::ASCII.GetString($reply, 0, $count) }
        if ($text -notmatch '200 OK') { return 'вверх без ответа 200' }
        '{0:F1} МБ/с вверх ({1:F2} с)' -f ($Size / 1MB / $watch.Elapsed.TotalSeconds), $watch.Elapsed.TotalSeconds
    } finally { $client.Close() }
}
function Get-Median([double[]]$Values) {
    $Values = @($Values | Sort-Object); if (-not $Values.Count) { return 'нет ответов' }
    '{0:F1} мс медиана, {1:F1} мс худшее, ответов {2}' -f $Values[[int][Math]::Floor($Values.Count / 2)], $Values[-1], $Values.Count
}
function Get-DnsQuery([string]$Label) {
    $id = Get-Random -Maximum 65535; $memory = New-Object IO.MemoryStream
    $memory.Write([byte[]]@([byte]($id -shr 8), [byte]($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0), 0, 12)
    foreach ($part in $Label.Split('.')) { $bytes = [Text.Encoding]::ASCII.GetBytes($part); $memory.WriteByte($bytes.Length); $memory.Write($bytes, 0, $bytes.Length) }
    $memory.Write([byte[]]@(0, 0, 1, 0, 1), 0, 5); $memory.ToArray()
}
function Measure-Udp([Net.IPAddress]$Ip, [int]$Port, [scriptblock]$Payload) {
    $udp = New-Object Net.Sockets.UdpClient $Ip.AddressFamily; $udp.Client.ReceiveTimeout = 2000; $udp.Connect($Ip, $Port); $times = @()
    foreach ($n in 1..50) {
        $bytes = & $Payload $n; $watch = [Diagnostics.Stopwatch]::StartNew(); $null = $udp.Send($bytes, $bytes.Length)
        try { $from = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0; $null = $udp.Receive([ref]$from); if ($n -gt 1) { $times += $watch.Elapsed.TotalMilliseconds } } catch { }
        Start-Sleep -Milliseconds 40
    }
    $udp.Close(); Get-Median $times
}
# Фоновая загрузка Windows (Delivery Optimization) искажает замер: при запущенной службе DoSvc он помечается грязным.
function Get-DeliveryState {
    $delivery = Get-Service DoSvc -ErrorAction SilentlyContinue
    if ($delivery -and $delivery.Status -ne 'Stopped') { "DoSvc=$($delivery.Status) ЗАМЕР ГРЯЗНЫЙ" } elseif ($delivery) { 'DoSvc=Stopped' } else { 'DoSvc=нет' }
}
function Measure-Speed([string]$Name, [int]$Tries = 3, [switch]$BulkOnly) {
    $ip = [Net.IPAddress]$to.far4; $size = 10MB
    Write-Line "СКОРОСТЬ $Name стенд перед замером: $(Get-DeliveryState)"
    if (-not $BulkOnly) {
        $echo = { param($n) [Text.Encoding]::ASCII.GetBytes("$Prefix-$Name echo $n") }
        $dns = { param($n) Get-DnsQuery "q$n.$Prefix-$Name.stand.test" }
        foreach ($step in @(@('UDP-эхо', { Measure-Udp $ip 18082 $echo }), @('DNS-приёмник', { Measure-Udp $ip 15353 $dns }))) {
            Write-Line ('СКОРОСТЬ {0} {1}: {2}' -f $Name, $step[0], $(try { & $step[1] } catch { "ошибка $($_.Exception.Message)" }))
        }
        $times = @(); $bad = 0
        foreach ($n in 1..50) {
            Clear-DnsClientCache; $watch = [Diagnostics.Stopwatch]::StartNew()
            try { $null = Resolve-DnsName example.com -Type A -DnsOnly -QuickTimeout -ErrorAction Stop; $times += $watch.Elapsed.TotalMilliseconds } catch { $bad++ }
            Start-Sleep -Milliseconds 40
        }
        Write-Line "СКОРОСТЬ $Name DNS-системный: $(Get-Median $times); ошибок $bad"
    }
    foreach ($try in 1..$Tries) {
        $down = try { Measure-Down $ip $Name $size } catch { "вниз ошибка $($_.Exception.Message)" }
        $up = try { Measure-Up $ip $Name $size } catch { "вверх ошибка $($_.Exception.Message)" }
        Write-Line "СКОРОСТЬ $Name попытка $try $down; $up; $(Get-DeliveryState)"
    }
}
