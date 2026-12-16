# TCP и UDP через оба кольца. Проба отражает пакеты, меняя адреса местами,
# поэтому соединение с адресом собеседника приходит на слушатель этого же гостя.
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Tasks;
public static class AegisTraffic {
    static byte[] Pattern(int seed, int length) {
        byte[] data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }
    // Возвращает скорость в Мбит/с; при расхождении длины или хеша бросает исключение.
    public static double Tcp(string local, string peer, long bytes) {
        TcpListener listener = new TcpListener(IPAddress.Parse(local), 0);
        listener.Start();
        try {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<string> server = Task.Run(() => {
                using (TcpClient accepted = listener.AcceptTcpClient())
                using (SHA256 hash = SHA256.Create()) {
                    if (!((IPEndPoint)accepted.Client.RemoteEndPoint).Address.Equals(IPAddress.Parse(peer)))
                        throw new Exception("соединение пришло не через адаптер");
                    accepted.ReceiveTimeout = 30000;
                    NetworkStream input = accepted.GetStream();
                    byte[] buffer = new byte[65536];
                    long total = 0;
                    for (int n; (n = input.Read(buffer, 0, buffer.Length)) > 0; total += n)
                        hash.TransformBlock(buffer, 0, n, null, 0);
                    hash.TransformFinalBlock(buffer, 0, 0);
                    string reply = total + ":" + BitConverter.ToString(hash.Hash);
                    byte[] answer = System.Text.Encoding.ASCII.GetBytes(reply);
                    input.Write(answer, 0, answer.Length);
                    return reply;
                }
            });
            using (TcpClient client = new TcpClient(new IPEndPoint(IPAddress.Parse(local), 0)))
            using (SHA256 hash = SHA256.Create()) {
                client.SendTimeout = client.ReceiveTimeout = 30000;
                Stopwatch watch = Stopwatch.StartNew();
                client.Connect(IPAddress.Parse(peer), port);
                NetworkStream output = client.GetStream();
                byte[] block = Pattern(7, 65536);
                long left = bytes;
                while (left > 0) {
                    int n = (int)Math.Min(left, block.Length);
                    output.Write(block, 0, n);
                    hash.TransformBlock(block, 0, n, null, 0);
                    left -= n;
                }
                hash.TransformFinalBlock(block, 0, 0);
                client.Client.Shutdown(SocketShutdown.Send);
                string expected = bytes + ":" + BitConverter.ToString(hash.Hash), got = "";
                byte[] buffer = new byte[256];
                for (int n; (n = output.Read(buffer, 0, buffer.Length)) > 0;)
                    got += System.Text.Encoding.ASCII.GetString(buffer, 0, n);
                watch.Stop();
                if (got != expected || server.Result != expected)
                    throw new Exception("TCP: получено " + got + ", ожидалось " + expected);
                return bytes * 8 / watch.Elapsed.TotalSeconds / 1e6;
            }
        } finally { listener.Stop(); }
    }
    // Возвращает число дошедших датаграмм; испорченная датаграмма — исключение.
    public static int Udp(string local, string peer, int count, int size) {
        using (UdpClient receiver = new UdpClient(new IPEndPoint(IPAddress.Parse(local), 0)))
        using (UdpClient sender = new UdpClient(new IPEndPoint(IPAddress.Parse(local), 0))) {
            receiver.Client.ReceiveBufferSize = 4 << 20;
            receiver.Client.ReceiveTimeout = 2000;
            IPEndPoint target = new IPEndPoint(IPAddress.Parse(peer), ((IPEndPoint)receiver.Client.LocalEndPoint).Port);
            byte[] data = Pattern(11, size);
            int received = 0;
            for (int sent = 0; sent < count;) {
                for (int i = 0; i < 32 && sent < count; i++, sent++) sender.Send(data, data.Length, target);
                while (received < sent) {
                    IPEndPoint from = null;
                    byte[] packet;
                    try { packet = receiver.Receive(ref from); } catch (SocketException) { break; }
                    if (packet.Length != size || BitConverter.ToString(packet) != BitConverter.ToString(data))
                        throw new Exception("UDP: датаграмма испорчена");
                    received++;
                }
            }
            return received;
        }
    }
}
'@

function Show-Discards([int]$Index, [string]$After) {
    $name = (Get-NetAdapter -IncludeHidden | Where-Object ifIndex -eq $Index).Name
    $row = Get-NetAdapterStatistics -Name $name
    Write-Host ('Отброшено после {0}: стек -> кольцо {1}, кольцо -> стек {2}' -f `
        $After, $row.OutboundDiscardedPackets, $row.ReceivedDiscardedPackets)
}

function Test-Transport([int]$Index, [long]$Megabytes = 256) {
    $rule = 'AegisTunProbeTraffic'
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow `
        -LocalAddress '192.0.2.1', '2001:db8::1' -RemoteAddress '192.0.2.2', '2001:db8::2' | Out-Null
    try {
        foreach ($pair in @(@('192.0.2.1', '192.0.2.2'), @('2001:db8::1', '2001:db8::2'))) {
            Show-Discards $Index 'предыдущего шага'
            $rate = [AegisTraffic]::Tcp($pair[0], $pair[1], $Megabytes * 1MB)
            Write-Host ('TCP {0}: {1} МБ, хеш совпал, {2:N0} Мбит/с' -f $pair[1], $Megabytes, $rate)
            Show-Discards $Index 'TCP'
            foreach ($size in @(1, 512, 1200)) {
                $received = [AegisTraffic]::Udp($pair[0], $pair[1], 2000, $size)
                Write-Host "UDP $($pair[1]): размер $size, дошло $received из 2000"
                Show-Discards $Index "UDP $size"
                if ($received -lt 1900) { throw 'UDP: потеряно больше 5 % датаграмм' }
            }
        }
    } finally { Remove-NetFirewallRule -Name $rule }
}

function Test-MtuLimit([int]$Index) {
    foreach ($family in @('IPv4', 'IPv6')) {
        $interface = Get-NetIPInterface -InterfaceIndex $Index -AddressFamily $family
        if ($interface.NlMtu -ne 1280) { throw "MTU $family = $($interface.NlMtu)" }
    }
    $output = & ping.exe -4 -n 1 -w 2000 -f -l 1253 192.0.2.2
    $code = $LASTEXITCODE
    $output | Out-Host
    if ($code -eq 0) { throw 'Пакет длиннее MTU с запретом фрагментации прошёл' }
    # Тишина вместо отказа стека выглядит как «Request timed out» и считается потерей, а не отправкой.
    if (($output -join ' ') -match 'TTL=|timed out') { throw 'Нет немедленного отказа для пакета длиннее MTU' }
}
