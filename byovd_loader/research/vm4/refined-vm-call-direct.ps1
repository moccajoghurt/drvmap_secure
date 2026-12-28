$ErrorActionPreference = 'Stop'
$root = 'C:\Users\remote\refined-minimal'
foreach ($name in 'winapi.py','dbutil.py','kernel.py','pe_image.py','call_gate.py') {
    if (-not (Test-Path "$root\byovd\$name")) { throw "Minimal payload incomplete: $name" }
}
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
Invoke-Command -Session $s -ScriptBlock { Remove-Item C:\Windows\Temp\refined-minimal -Recurse -Force -ErrorAction SilentlyContinue }
Copy-Item C:\Users\remote\refined-minimal C:\Windows\Temp\refined-minimal -ToSession $s -Recurse -Force
Copy-Item C:\Users\remote\refined-minimal-check.py C:\Windows\Temp\refined-minimal-check.py -ToSession $s -Force
Copy-Item C:\Users\remote\refined-execute-on-vm.ps1 C:\Windows\Temp\refined-execute-on-vm.ps1 -ToSession $s -Force
Invoke-Command -Session $s -ScriptBlock { Get-FileHash C:\Windows\Temp\refined-minimal-check.py | Format-List }
Invoke-Command -Session $s -ScriptBlock { $ErrorActionPreference = 'Continue'; & $PSHOME\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\refined-execute-on-vm.ps1; exit $LASTEXITCODE }
Remove-PSSession $s -ErrorAction SilentlyContinue
