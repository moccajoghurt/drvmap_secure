$ErrorActionPreference = 'Stop'
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
Invoke-Command -Session $s -ScriptBlock { Remove-Item C:\Windows\Temp\refined-minimal -Recurse -Force -ErrorAction SilentlyContinue }
Copy-Item C:\Users\remote\refined-minimal C:\Windows\Temp\refined-minimal -ToSession $s -Recurse -Force
Copy-Item C:\Users\remote\refined-export-check.py C:\Windows\Temp\refined-export-check.py -ToSession $s -Force
try {
    Invoke-Command -Session $s -ScriptBlock {
        $ErrorActionPreference = 'Continue'
        $py = (Get-Content C:\OfficeScripts\hub.json -Raw | ConvertFrom-Json).python
        Remove-Item C:\Windows\Temp\refined-minimal\byovd\__pycache__ -Recurse -Force -ErrorAction SilentlyContinue
        $env:PYTHONDONTWRITEBYTECODE = '1'
        Remove-Item C:\Windows\Temp\refined-export-check.out,C:\Windows\Temp\refined-export-check.err -Force -ErrorAction SilentlyContinue
        $env:PYTHONPATH = 'C:\Windows\Temp\refined-minimal'
        $p = Start-Process -FilePath $py -ArgumentList '-B','C:\Windows\Temp\refined-export-check.py' -RedirectStandardOutput 'C:\Windows\Temp\refined-export-check.out' -RedirectStandardError 'C:\Windows\Temp\refined-export-check.err' -PassThru -Wait -NoNewWindow
        Remove-Item Env:\PYTHONPATH
        'DISK_CHECK_STDOUT_BEGIN'; Get-Content C:\Windows\Temp\refined-export-check.out -Raw; 'DISK_CHECK_STDOUT_END'
        'DISK_CHECK_STDERR_BEGIN'; Get-Content C:\Windows\Temp\refined-export-check.err -Raw; 'DISK_CHECK_STDERR_END'
        exit $p.ExitCode
    }
} finally { if ($null -ne $s) { Remove-PSSession $s -ErrorAction SilentlyContinue } }
