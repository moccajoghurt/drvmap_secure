$ErrorActionPreference = 'Continue'
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
Invoke-Command -Session $s -ScriptBlock {
    Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime,BuildNumber,OSArchitecture
    Get-CimInstance Win32_SystemDriver -Filter "Name='DBUtilDrv2'" | Select-Object Name,State,PathName
    Get-Item C:\Windows\System32\drivers\DBUtilDrv2.sys,C:\Windows\Temp\refined-readonly-package\DBUtilDrv2.sys -ErrorAction Continue | Select-Object FullName,Length
    Get-FileHash C:\Windows\System32\drivers\DBUtilDrv2.sys -ErrorAction Continue
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001} -MaxEvents 2 -ErrorAction Continue | Format-List TimeCreated,Message
    Get-ChildItem C:\Windows\Minidump -ErrorAction Continue | Select-Object LastWriteTime,Name
    Get-Content C:\Windows\Temp\refined-minimal-check.out -Raw
    Get-Content C:\Windows\Temp\refined-minimal-check.err -Raw
    Copy-Item C:\Windows\Minidump\122826-2234-01.dmp C:\Users\Public\refined-pagefault.dmp -Force
}
Remove-PSSession $s -ErrorAction SilentlyContinue
