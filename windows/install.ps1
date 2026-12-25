#Requires -RunAsAdministrator
<#
  Sets ai-dlp up once its files are in Program Files\ai-dlp. The MSI runs it (as SYSTEM); run it
  again after editing domains.txt. Settings, secrets and the CA of an installed ai-dlp are kept.
  Nothing is inspected until `ai-dlp on`.
  -CertificateOnly: only makes the certificate for domains.txt and has Windows trust it.
  -UserSid: whose env files are scanned, and who sees the stored requests: the one who installs.
  The MSI names them; without it, the administrator who runs this. Written down once.
#>
param([switch]$CertificateOnly, [string]$UserSid)
$ErrorActionPreference = 'Stop'
$App   = $PSScriptRoot
$Exe   = Join-Path $App 'ai-dlp.exe'
$Conf  = Join-Path $env:ProgramData 'ai-dlp'
$State = Join-Path $Conf 'state'
$Logs  = Join-Path $Conf 'logs'
$System, $Admins, $Users = '*S-1-5-18', '*S-1-5-32-544', '*S-1-5-32-545'
if ($Conf -ne 'C:\ProgramData\ai-dlp') { throw "ai-dlp keeps its settings in C:\ProgramData, and this machine's is $env:ProgramData." }

# A program's exit code counts, what it says on stderr does not.
function Invoke-Program([string]$Program) {
    $ErrorActionPreference = 'Continue'
    $said = & $Program @args 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$Program $args failed ($LASTEXITCODE): $($said -join ' ')" }
    $said
}

# Any user can make a folder in ProgramData: one that is there already, with a CA key of theirs
# say, must not be taken over. Looked at, locked, and looked at again.
function Assert-Trusted {
    $trusted = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    foreach ($item in @(Get-Item -LiteralPath $Conf -Force) + @(Get-ChildItem -LiteralPath $Conf -Force -Recurse)) {
        $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
        $admin = $trusted -contains $owner
        if (-not $admin) {
            $admin = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $owner })
        }
        if (-not $admin -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "$($item.FullName) is not an administrator's own file. Look at it, remove it, and install again."
        }
    }
}
# The CA: only for the listed domains, kept while it covers them.
function Update-Certificate {
    $ca = Join-Path $Conf 'ca.pem'
    $old = if (Test-Path $ca) { (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ca).Thumbprint }
    Invoke-Program $Exe make-ca (Join-Path $Conf 'domains.txt') $State $ca | Out-Null
    Invoke-Program $Exe make-ca --verify $ca (Join-Path $Conf 'domains.txt') | Out-Null
    $new = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ca).Thumbprint
    Invoke-Program certutil.exe -f -addstore Root $ca | Out-Null
    if ($old -and $old -ne $new) { Remove-Item "Cert:\LocalMachine\Root\$old" -ErrorAction SilentlyContinue }
    if ($old -eq $new) { 'ca: kept' } else { 'ca: new' }
}
if ($CertificateOnly) { Update-Certificate; exit 0 }

New-Item -ItemType Directory -Force -Path $Conf | Out-Null
Assert-Trusted
Invoke-Program icacls.exe $Conf /inheritance:r /grant:r "${System}:(OI)(CI)F" "${Admins}:(OI)(CI)F" "${Users}:(OI)(CI)RX" | Out-Null
Assert-Trusted
New-Item -ItemType Directory -Force -Path $State, $Logs | Out-Null
foreach ($dir in $State, $Logs) {   # the CA's key and the learned secrets; the log
    Invoke-Program icacls.exe $dir /inheritance:r /grant:r "${System}:(OI)(CI)F" "${Admins}:(OI)(CI)F" | Out-Null
}
Invoke-Program icacls.exe $Logs /grant "${Users}:(OI)(CI)RX" | Out-Null
# The user's own once they were changed in the desktop app.
if (-not ((Test-Path (Join-Path $Conf 'gitleaks.own')) -and (Test-Path (Join-Path $Conf 'gitleaks.toml')))) {
    Copy-Item -Force (Join-Path $App 'gitleaks.toml') $Conf
}
if (-not (Test-Path (Join-Path $Conf 'domains.txt'))) { Copy-Item (Join-Path $App 'domains.txt') $Conf }
foreach ($name in 'options.conf', 'allow.txt', 'secrets.txt', 'harvested.txt') {
    $file = Join-Path $Conf $name
    if (-not (Test-Path $file)) { New-Item -ItemType File -Path $file | Out-Null }
}
foreach ($name in 'secrets.txt', 'harvested.txt') {   # an update of a file keeps these rights
    Invoke-Program icacls.exe (Join-Path $Conf $name) /inheritance:r /grant:r "${System}:F" "${Admins}:F" | Out-Null
}
$owner = Join-Path $Conf 'owner'
if (-not (Test-Path $owner)) {
    if (-not $UserSid) { $UserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    # A person's account, of this machine or its domain, or of Entra: never SYSTEM.
    if ($UserSid -match '^S-1-(5-21|12-1)(-\d+){4}$') { [IO.File]::WriteAllText($owner, $UserSid) }
    else { Write-Warning 'It is not known who installs ai-dlp: env files are not scanned, and requests are not kept.' }
}
# The last requests, redacted: for ai-dlp's user alone.
$requests = Join-Path $Logs 'requests'
if (-not (Test-Path $requests)) {
    New-Item -ItemType Directory -Path $requests | Out-Null
    Invoke-Program icacls.exe $requests /inheritance:r /grant:r "${System}:(OI)(CI)F" "${Admins}:(OI)(CI)F" | Out-Null
    if (Test-Path $owner) { Invoke-Program icacls.exe $requests /grant "*$([IO.File]::ReadAllText($owner)):(OI)(CI)RX" | Out-Null }
}

Update-Certificate | Out-Null
$ca = Join-Path $Conf 'ca.pem'

# Node programs (Claude Code) trust only the certificates this names besides their own.
$node = [Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'Machine')
if (-not $node) { [Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', $ca, 'Machine') }
elseif ($node -ne $ca) { Write-Warning "NODE_EXTRA_CA_CERTS is $node already: left as it is, Node programs may refuse ai-dlp's certificate." }

# Browsers: no QUIC, and no Encrypted Client Hello, which hides the name of the site.
foreach ($key in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave') {
    $path = "HKLM:\SOFTWARE\Policies\$key"
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    foreach ($name in 'QuicAllowed', 'EncryptedClientHelloEnabled') {
        New-ItemProperty -Path $path -Name $name -Value 0 -PropertyType DWord -Force | Out-Null
    }
}
$firefox = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
foreach ($path in "$firefox\DNSOverHTTPS", "$firefox\Certificates") {
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
}
New-ItemProperty -Path "$firefox\DNSOverHTTPS" -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$firefox\DNSOverHTTPS" -Name Locked -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$firefox\Certificates" -Name ImportEnterpriseRoots -Value 1 -PropertyType DWord -Force | Out-Null

$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if (($path -split ';') -notcontains $App) {
    [Environment]::SetEnvironmentVariable('Path', $path.TrimEnd(';') + ';' + $App, 'Machine')
}

# Windows' firewall. Turned packets arrive as if from the network, so the proxy may take them (it
# refuses a connection that was not turned). The two rules of `ai-dlp on` are off until then.
$service = Get-Service ai-dlp -ErrorAction SilentlyContinue
$on = $service -and $service.StartType -eq 'Automatic'
Get-NetFirewallRule -Group 'ai-dlp' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Group 'ai-dlp' -DisplayName 'ai-dlp proxy' -Direction Inbound -Action Allow -Program $Exe -Protocol TCP -LocalPort 18443 | Out-Null
$enabled = if ($on) { 'True' } else { 'False' }
New-NetFirewallRule -Group 'ai-dlp' -DisplayName 'ai-dlp routing: no QUIC' -Enabled $enabled -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 | Out-Null
New-NetFirewallRule -Group 'ai-dlp' -DisplayName 'ai-dlp routing: no HTTPS over IPv6' -Enabled $enabled -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress '2000::/3' | Out-Null

# The service: starts again a second after it dies.
if ($service) { if ($service.Status -ne 'Stopped') { Stop-Service ai-dlp -Force } }
else { New-Service -Name ai-dlp -DisplayName 'ai-dlp' -Description 'Redacts secrets from traffic to AI services' -BinaryPathName "`"$Exe`" service" -StartupType Disabled | Out-Null }
Invoke-Program sc.exe failure ai-dlp reset= 60 actions= restart/1000/restart/1000/restart/1000 | Out-Null
if ($on) { Start-Service ai-dlp }

# Env files and tools' logins, every 15 minutes: SYSTEM starts the scan, as the user who is logged in.
$action = New-ScheduledTaskAction -Execute $Exe -Argument 'harvest-task'
$often = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
$as = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'ai-dlp harvest' -Action $action -Trigger $often -Settings $settings -Principal $as -Force | Out-Null
Write-Host 'ai-dlp is installed. Turn it on in a new terminal, opened as administrator: ai-dlp on'
