$ErrorActionPreference = 'Stop'
$vm = Get-VM TURBO-VM4
$notes = $vm.Notes | ConvertFrom-Json
$cred = New-Object PSCredential($notes.UserName, (ConvertTo-SecureString $env:TURBO_VM_PASSWORD -AsPlainText -Force))
$s = New-PSSession -VMName TURBO-VM4 -Credential $cred
try {
    Invoke-Command -Session $s -ScriptBlock {
        'REFINED_MINIMAL_CHECK_LOG_BEGIN'
        Get-Content C:\Windows\Temp\refined-minimal-check.log -Raw -ErrorAction Continue
        'REFINED_MINIMAL_CHECK_LOG_END'
        Get-Item C:\Windows\Temp\refined-minimal-check.log -ErrorAction SilentlyContinue | Select-Object Length,LastWriteTime
        Get-Process | Where-Object { $_.ProcessName -match 'Blizzard|Battle|Warcraft|Wow|agent|turbo' } | Select-Object ProcessName,Id
    }
} finally { Remove-PSSession $s -ErrorAction SilentlyContinue }
