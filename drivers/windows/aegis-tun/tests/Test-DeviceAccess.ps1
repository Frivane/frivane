<#
Проверка пункта 4 приёмки при работающей тестовой службе AegisTunProbe:
права на управляющее устройство, имя ниже устройства, дескриптор без прав
данных и второй CREATE. Обычный пользователь и LOCAL SERVICE проверяются
временными задачами планировщика; задачи удаляются в конце.
#>
[CmdletBinding()]
param([string]$Directory = $env:TEMP, [string]$ChildResult = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class AegisAccess {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, int inputBytes, byte[] output, int outputBytes, out int returned, IntPtr overlapped);
    public const uint ReadWrite = 0xC0000000;
    public const uint Create = 0x0022E000, Exchange = 0x0022E008;
    public static int Open(string path, uint access) {
        using (SafeFileHandle file = CreateFileW(path, access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            return file.IsInvalid ? Marshal.GetLastWin32Error() : 0;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CreateRestrictedToken(IntPtr token, uint flags, uint disable, ref SidAndAttributes sids, uint delete, IntPtr privileges, uint restrict, IntPtr restricting, out IntPtr result);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool ImpersonateLoggedOnUser(IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool RevertToSelf();
    // Открывает пути от имени текущего пользователя с погашенной группой администраторов:
    // при выключенном UAC даже обычный запуск имеет полный токен.
    public static int[] OpenWithoutAdministrators(string[] paths, uint access, out bool administrator) {
        IntPtr token, limited;
        if (!OpenProcessToken(GetCurrentProcess(), 0x000F01FF, out token)) throw new System.ComponentModel.Win32Exception();
        SecurityIdentifier group = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        byte[] bytes = new byte[group.BinaryLength];
        group.GetBinaryForm(bytes, 0);
        GCHandle pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try {
            SidAndAttributes sid = new SidAndAttributes { Sid = pinned.AddrOfPinnedObject() };
            if (!CreateRestrictedToken(token, 1, 1, ref sid, 0, IntPtr.Zero, 0, IntPtr.Zero, out limited)) throw new System.ComponentModel.Win32Exception();
        } finally { pinned.Free(); }
        if (!ImpersonateLoggedOnUser(limited)) throw new System.ComponentModel.Win32Exception();
        try {
            using (WindowsIdentity self = WindowsIdentity.GetCurrent())
                administrator = new WindowsPrincipal(self).IsInRole(WindowsBuiltInRole.Administrator);
            int[] codes = new int[paths.Length];
            for (int i = 0; i < paths.Length; i++) codes[i] = Open(paths[i], access);
            return codes;
        } finally { RevertToSelf(); }
    }
    public static int Control(uint access, uint code, string adapter, int outputBytes) {
        byte[] request = new byte[148];
        BitConverter.GetBytes(2u).CopyTo(request, 0);
        BitConverter.GetBytes(1280u).CopyTo(request, 4);
        BitConverter.GetBytes(0x200000u).CopyTo(request, 8);
        BitConverter.GetBytes((uint)adapter.Length).CopyTo(request, 12);
        Encoding.Unicode.GetBytes(adapter).CopyTo(request, 16);
        using (SafeFileHandle file = CreateFileW(@"\\.\AegisTun", access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (file.IsInvalid) return -Marshal.GetLastWin32Error();
            int returned;
            return DeviceIoControl(file, code, request, request.Length, new byte[outputBytes], outputBytes, out returned, IntPtr.Zero)
                ? 0 : Marshal.GetLastWin32Error();
        }
    }
}
'@
$paths = @('\\.\AegisTun', '\\.\AegisTun\x')
if ($ChildResult) {
    $row = [ordered]@{ user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    $administrator = $true
    $codes = [AegisAccess]::OpenWithoutAdministrators($paths, [AegisAccess]::ReadWrite, [ref]$administrator)
    $row['administrator'] = $administrator
    for ($i = 0; $i -lt $paths.Count; $i++) { $row[$paths[$i]] = $codes[$i] }
    $row | ConvertTo-Json | Set-Content -Encoding UTF8 $ChildResult
    exit 0
}

if ((Get-Service AegisTunProbe).Status -ne 'Running') { throw 'Тестовая служба не работает' }
$script:failed = 0
function Check([string]$Name, $Actual, $Expected) {
    $ok = "$Actual" -eq "$Expected"
    if (-not $ok) { $script:failed++ }
    "{0}  {1}: получено {2}, ожидалось {3}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $Name, $Actual, $Expected
}

Check 'администратор, устройство' ([AegisAccess]::Open($paths[0], [AegisAccess]::ReadWrite)) 0
Check 'администратор, имя ниже устройства' ([AegisAccess]::Open($paths[1], [AegisAccess]::ReadWrite)) 5
Check 'CREATE без прав данных' ([AegisAccess]::Control(0x80, [AegisAccess]::Create, 'AEGIS-driver-test', 24)) 5
Check 'второй CREATE того же имени' ([AegisAccess]::Control([AegisAccess]::ReadWrite, [AegisAccess]::Create, 'AEGIS-driver-test', 24)) 170
Check 'CREATE чужого имени' ([AegisAccess]::Control([AegisAccess]::ReadWrite, [AegisAccess]::Create, 'AEGIS-other', 24)) 2
Check 'EXCHANGE без своей сессии' ([AegisAccess]::Control([AegisAccess]::ReadWrite, [AegisAccess]::Exchange, 'AEGIS-driver-test', 56)) 22

# Ребёнок пишет туда, куда могут писать обычные пользователи.
$shared = Join-Path $Directory ('access-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $shared | Out-Null
& icacls.exe $shared /grant '*S-1-5-32-545:(OI)(CI)M' '*S-1-5-19:(OI)(CI)M' | Out-Null
Copy-Item $PSCommandPath $shared
$principals = [ordered]@{
    'LOCAL SERVICE' = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount
    'обычный пользователь' = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
}
$number = 0
try {
    foreach ($name in $principals.Keys) {
        $number++
        $task = "AegisDriverAccess$number"
        $output = Join-Path $shared "child-$number.json"
        $script = Join-Path $shared (Split-Path $PSCommandPath -Leaf)
        $action = New-ScheduledTaskAction -Execute powershell.exe `
            -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`" -ChildResult `"$output`""
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principals[$name] -Force | Out-Null
        try {
            Start-ScheduledTask $task
            $deadline = (Get-Date).AddSeconds(60)
            while (-not (Test-Path $output) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
            Start-Sleep -Milliseconds 500
            if (-not (Test-Path $output)) { Check "$name, запуск" 'нет ответа' 'ответ'; continue }
            $row = Get-Content $output -Raw | ConvertFrom-Json
            "      $name = $($row.user)"
            Check "$name, группа администраторов действует" $row.administrator 'False'
            foreach ($path in $paths) { Check "$name, $path" $row.$path 5 }
        } finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
    }
} finally { Remove-Item $shared -Recurse -Force }
"Отказов: $script:failed"
if ($script:failed) { throw 'Проверка доступа не прошла' }
