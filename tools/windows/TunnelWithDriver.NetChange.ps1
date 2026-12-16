# Смена сети (i10) для Test-TunnelWithDriver.ps1: подключается точкой и работает в его области
# (Set-Phase, Wait-Tunnel, Assert-That, Write-Line). Отдельно не запускается.
# Спецификация: «адрес,адрес,…@шлюз/длина», например 10.0.2.16,10.0.2.15@10.0.2.2/24 (QEMU user-net).
# Каждый круг: для каждого адреса сетевая карта выключается и включается, старые адреса и маршрут
# по умолчанию снимаются, ставится новый адрес; затем возврат к DHCP. После каждой смены ждём туннель:
# строка ВОССТАНОВЛЕНИЕ — мс от готовой сети до первого соединения через туннель. Фазы LEAK-*:
# прямой пакет в них — утечка для захвата и приёмника.
function Test-NetChange([string]$Spec, [int]$Rounds = 3) {
    if ($Spec -notmatch '^([0-9.,]+)@([0-9.]+)/([0-9]+)$') { throw "NetChange: спецификация $Spec" }
    $addresses = $Matches[1] -split ','; $gateway = $Matches[2]; $prefix = [int]$Matches[3]
    $card = Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Wintun|Aegis' } | Select-Object -First 1
    if (-not $card) { throw 'NetChange: нет физической сетевой карты' }
    $times = @()
    for ($round = 1; $round -le $Rounds; $round++) {
        foreach ($step in @($addresses) + 'dhcp') {
            $name = "netchange-$round-$($step -replace '\.', '_')"
            Set-Phase "LEAK-$name"
            Disable-NetAdapter -Name $card.Name -Confirm:$false; Start-Sleep -Seconds 4
            Enable-NetAdapter -Name $card.Name -Confirm:$false; Start-Sleep -Seconds 2
            if ($step -eq 'dhcp') {
                Set-NetIPInterface -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -Dhcp Enabled
                Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ResetServerAddresses
            } else {
                Get-NetIPAddress -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
                Remove-NetRoute -InterfaceIndex $card.ifIndex -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
                $null = New-NetIPAddress -InterfaceIndex $card.ifIndex -IPAddress $step -PrefixLength $prefix -DefaultGateway $gateway
            }
            $watch = [Diagnostics.Stopwatch]::StartNew()
            Wait-Tunnel $name
            $times += $watch.ElapsedMilliseconds
            Write-Line "ВОССТАНОВЛЕНИЕ $name ms=$($watch.ElapsedMilliseconds) служба=$(Get-ServiceFacts)"
        }
    }
    $sorted = $times | Sort-Object
    Write-Line ('ВОССТАНОВЛЕНИЕ итог смен={0} медиана_ms={1} худшее_ms={2}' -f $sorted.Count, $sorted[[int][Math]::Floor(($sorted.Count - 1) / 2)], $sorted[-1])
    Assert-That 'смена-сети-туннель-вернулся-каждый-раз' ($sorted.Count -eq $Rounds * (@($addresses).Count + 1) -and $sorted[-1] -lt 90000) "худшее $($sorted[-1]) мс"
}
