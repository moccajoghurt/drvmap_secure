$ErrorActionPreference = 'Continue'
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
Invoke-Command -Session $s -ScriptBlock { Get-Item C:\Windows\Minidump\122826-2234-01.dmp | Select-Object Length; Get-Process | Where-Object { $_.ProcessName -match 'python|powershell|refined' } | Select-Object ProcessName,Id,StartTime }
Copy-Item C:\Windows\Minidump\122826-2234-01.dmp C:\Users\remote\refined-pagefault.dmp -FromSession $s -Force
Remove-PSSession $s -ErrorAction SilentlyContinue
Get-Item C:\Users\remote\refined-pagefault.dmp | Select-Object Length
