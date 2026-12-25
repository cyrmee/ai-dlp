#Requires -RunAsAdministrator
<# What install.ps1 set up is taken back. The settings and lists stay in ProgramData\ai-dlp. #>
$ErrorActionPreference = 'Continue'
$App  = $PSScriptRoot
$Conf = Join-Path $env:ProgramData 'ai-dlp'
Unregister-ScheduledTask -TaskName 'ai-dlp harvest' -Confirm:$false -ErrorAction SilentlyContinue
Stop-Service ai-dlp -Force -ErrorAction SilentlyContinue
& sc.exe delete ai-dlp | Out-Null
& sc.exe stop WinDivert 2>$null | Out-Null
& sc.exe delete WinDivert 2>$null | Out-Null
Get-NetFirewallRule -Group 'ai-dlp' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$ca = Join-Path $Conf 'ca.pem'
if (Test-Path $ca) {
    $print = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ca).Thumbprint
    Remove-Item "Cert:\LocalMachine\Root\$print" -ErrorAction SilentlyContinue
}
if ([Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'Machine') -eq $ca) {
    [Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $null, 'Machine')
}
foreach ($key in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave') {
    foreach ($name in 'QuicAllowed', 'EncryptedClientHelloEnabled') {
        Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\$key" -Name $name -ErrorAction SilentlyContinue
    }
}
$firefox = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
Remove-Item "$firefox\DNSOverHTTPS" -Recurse -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "$firefox\Certificates" -Name ImportEnterpriseRoots -ErrorAction SilentlyContinue
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
[Environment]::SetEnvironmentVariable('Path', (($path -split ';' | Where-Object { $_ -ne $App }) -join ';'), 'Machine')
Remove-Item -Recurse -Force (Join-Path $Conf 'state'), $ca -ErrorAction SilentlyContinue   # the CA and its key
exit 0
