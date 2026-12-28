$ErrorActionPreference = 'Continue'
Get-VM TURBO-VM4 | Select-Object Name,State,Status,Uptime
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
Invoke-Command -Session $s -ScriptBlock {
    Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime,BuildNumber
    Get-Service DBUtilDrv2 -ErrorAction Continue | Select-Object Name,Status,StartType
    foreach ($path in 'C:\Windows\Temp\refined-minimal-check.out','C:\Windows\Temp\refined-minimal-check.err') {
        $path
        if (Test-Path $path) { Get-Item $path | Select-Object Length,LastWriteTime; Get-Content $path -Raw }
    }
}
Remove-PSSession $s -ErrorAction SilentlyContinue
