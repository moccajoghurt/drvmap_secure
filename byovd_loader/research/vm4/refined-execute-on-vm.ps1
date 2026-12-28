$ErrorActionPreference = 'SilentlyContinue'
$py = (Get-Content C:\OfficeScripts\hub.json -Raw | ConvertFrom-Json).python
if (-not $py) { throw 'Guest Python path unavailable' }
Remove-Item C:\Windows\Temp\refined-minimal\byovd\__pycache__ -Recurse -Force -ErrorAction SilentlyContinue
$env:PYTHONPATH = 'C:\Windows\Temp\refined-minimal'
$env:PYTHONDONTWRITEBYTECODE = '1'
& $py -B -c 'import byovd, byovd.call_gate as c; print("IMPORT", byovd.__file__, c.__file__); assert hasattr(c, "NtAddAtomCall")'
if ($LASTEXITCODE) { throw "Minimal import failed: $LASTEXITCODE" }
Write-Output 'MINIMAL_KERNEL_CALL_BEGIN'
Remove-Item C:\Windows\Temp\refined-minimal-check.out,C:\Windows\Temp\refined-minimal-check.err -Force -ErrorAction SilentlyContinue
$p = Start-Process -FilePath $py -ArgumentList '-B','C:\Windows\Temp\refined-minimal-check.py' -RedirectStandardOutput 'C:\Windows\Temp\refined-minimal-check.out' -RedirectStandardError 'C:\Windows\Temp\refined-minimal-check.err' -PassThru -Wait -NoNewWindow
$code = $p.ExitCode
Remove-Item Env:\PYTHONPATH
Write-Output 'MINIMAL_KERNEL_CALL_END'
'CHECK_STDOUT_BEGIN'; Get-Content C:\Windows\Temp\refined-minimal-check.out -Raw -ErrorAction Continue; 'CHECK_STDOUT_END'
'CHECK_STDERR_BEGIN'; Get-Content C:\Windows\Temp\refined-minimal-check.err -Raw -ErrorAction Continue; 'CHECK_STDERR_END'
if ($code) { exit $code }
