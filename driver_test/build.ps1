$ErrorActionPreference = 'Stop'
$sdk = 'C:\Program Files (x86)\Windows Kits\10'
$kit = Get-ChildItem "$sdk\Include" -Directory | Where-Object { Test-Path "$($_.FullName)\km\ntddk.h" } | Sort-Object Name -Descending | Select-Object -First 1
if (-not $kit) { throw 'No Windows kernel headers installed' }
$vcver = (Get-Content 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt').Trim()
$vc = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\$vcver"
$out = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$env:INCLUDE = "$sdk\Include\$($kit.Name)\km\crt;$sdk\Include\$($kit.Name)\km;$sdk\Include\$($kit.Name)\shared"
$env:LIB = "$sdk\Lib\$($kit.Name)\km\x64"
& "$vc\bin\Hostx64\x64\cl.exe" /nologo /c /W4 /WX /kernel /GS /GF /Gy /Zi /D_AMD64_ /DAMD64 /DWINVER=0x0A00 /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=NTDDI_WIN10_VB /DPOOL_NX_OPTIN=1 /Fo"$out\probe.obj" /Fd"$out\probe.pdb" "$PSScriptRoot\probe.c"
if ($LASTEXITCODE -ne 0) { throw "cl failed: $LASTEXITCODE" }
& "$vc\bin\Hostx64\x64\link.exe" /nologo /driver /entry:GsDriverEntry /subsystem:native /machine:x64 /incremental:no /nodefaultlib /debug /pdb:"$out\probe.pdb" /merge:PAGE=.text /merge:INIT=.text /out:"$out\probe.sys" "$out\probe.obj" ntoskrnl.lib wdmsec.lib aux_klib.lib BufferOverflowFastFailK.lib
if ($LASTEXITCODE -ne 0) { throw "link failed: $LASTEXITCODE" }
& "$vc\bin\Hostx64\x64\dumpbin.exe" /headers /imports /loadconfig "$out\probe.sys"
Get-FileHash "$out\probe.sys" -Algorithm SHA256
