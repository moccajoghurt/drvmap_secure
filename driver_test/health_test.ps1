param(
    [Parameter(Mandatory = $true)]
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class TurboProbeHealth {
    public struct Report {
        public uint Protocol;
        public uint Flags;
        public ulong KernelBase;
        public ulong DriverStart;
        public ulong DriverSize;
        public uint EntryStatus;
        public uint Padding;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] Marker;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr device, uint code,
        byte[] input, uint inputLength, [Out] byte[] output, uint outputLength,
        out uint returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    public static Report Read() {
        IntPtr device = CreateFileW(@"\\.\TurboKernelProbe", 0xC0000000, 3,
            IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (device == new IntPtr(-1))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Probe device open failed");
        try {
            byte[] wrongLength = new byte[59];
            uint returned;
            if (DeviceIoControl(device, 0x222200, null, 0, wrongLength, 59,
                                out returned, IntPtr.Zero))
                throw new Exception("59-byte health request unexpectedly succeeded");
            int shortError = Marshal.GetLastWin32Error();
            if (shortError != 122)
                throw new Win32Exception(shortError, "Unexpected short-buffer error");

            byte[] output = new byte[60];
            if (!DeviceIoControl(device, 0x222200, null, 0, output, 60,
                                 out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Health request failed");
            if (returned != 60)
                throw new Exception("Health request did not return exactly 60 bytes");
            IntPtr memory = Marshal.AllocHGlobal(60);
            try {
                Marshal.Copy(output, 0, memory, 60);
                Report report = (Report)Marshal.PtrToStructure(memory, typeof(Report));
            report.Marker = new byte[16];
            Marshal.Copy(memory, report.Marker, 40, 16);
                if (report.Padding != 0)
                    throw new Exception("Health report padding is not zero");
                return report;
            } finally {
                Marshal.FreeHGlobal(memory);
            }
        } finally {
            CloseHandle(device);
        }
    }
}
'@

if ($expectedMarker.Length -ne 16) { throw 'Internal marker length mismatch' }
$result = [ordered]@{
    CheckedAt = (Get-Date).ToString('o')
    Service = 'TurboKernelProbe'
    Ioctl = '0x222200'
    InputBytes = 0
    OutputBytes = 60
    HealthPassed = $false
    UnloadPassed = $false
}
$handleClosed = $false
try {
    if (Get-CimInstance Win32_Process | Where-Object {
        $_.Name -match '^(Battle\.net.*|Agent|Wow.*|BlizzardError)\.exe$'
    }) { throw 'Blizzard process present during probe lifecycle test' }
    & sc.exe start TurboKernelProbe | Out-String | Write-Output
    if ($LASTEXITCODE -ne 0) { throw "Probe service start failed: $LASTEXITCODE" }
    $health = [TurboProbeHealth]::Read()
    $marker = [Text.Encoding]::ASCII.GetString($health.Marker)
    $result.Health = [ordered]@{
        Protocol = ('0x{0:X8}' -f $health.Protocol)
        Flags = ('0x{0:X8}' -f $health.Flags)
        KernelBase = ('0x{0:X16}' -f $health.KernelBase)
        DriverStart = ('0x{0:X16}' -f $health.DriverStart)
        DriverSize = $health.DriverSize
        EntryStatus = ('0x{0:X8}' -f $health.EntryStatus)
        Marker = $marker
        ShortBufferError = 122
    }
    if ($health.Protocol -ne 0x00010000 -or $health.Flags -ne 1 -or
        $health.EntryStatus -ne 0 -or $health.KernelBase -eq 0 -or
        $health.DriverStart -eq 0 -or $health.DriverSize -eq 0 -or
        $marker -ne 'TURBO-PROBE-2630') {
        throw 'Health report did not satisfy its fixed contract'
    }
    $result.HealthPassed = $true
} finally {
    & sc.exe stop TurboKernelProbe | Out-String | Write-Output
    $stopExit = $LASTEXITCODE
    $stopped = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        $service = Get-CimInstance Win32_SystemDriver -Filter "Name='TurboKernelProbe'" -ErrorAction SilentlyContinue
        if (-not $service -or $service.State -eq 'Stopped') {
            $stopped = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    $result.StopExit = $stopExit
    $result.ServiceStopped = $stopped
    if (-not $stopped) {
        $result.UnloadError = 'Service did not enter Stopped state'
    } else {
        & sc.exe delete TurboKernelProbe | Out-String | Write-Output
        $result.DeleteExit = $LASTEXITCODE
        Start-Sleep -Milliseconds 500
        # The device must disappear after the service enters Stopped state.
        try {
            $null = [TurboProbeHealth]::Read()
            $result.DeviceAfterStop = 'unexpectedly present'
            $result.UnloadPassed = $false
        } catch {
            $result.DeviceAfterStop = $_.Exception.Message
            $result.UnloadPassed = ($_.Exception.InnerException -is [ComponentModel.Win32Exception] -and
                ([ComponentModel.Win32Exception]$_.Exception.InnerException).NativeErrorCode -eq 2)
        }
    }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ReportPath -Encoding ASCII
$result | ConvertTo-Json -Depth 5
if (-not $result.HealthPassed -or -not $result.UnloadPassed) { throw 'Probe lifecycle acceptance failed' }
