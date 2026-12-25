# The MSI on a real Windows, for GitHub's machines only: installed, on, off, upgraded, removed.
#   windows/ci-package.ps1 FILE.msi
param([string]$Msi)
if ($env:GITHUB_ACTIONS -ne 'true') { throw "for GitHub's machines only" }
$ErrorActionPreference = 'Continue'
$script:Failed = 0
$Conf = 'C:\ProgramData\ai-dlp'
$Exe = 'C:\Program Files\ai-dlp\ai-dlp.exe'
function Check([string]$What, [scriptblock]$Test) {
    $ok = $false
    try { $ok = [bool](& $Test) } catch { Write-Host "  $_" }
    if ($ok) { Write-Host "PASS $What" } else { Write-Host "FAIL $What"; $script:Failed = 1 }
}
function Msi([string[]]$Arguments) {
    $log = Join-Path $env:RUNNER_TEMP 'msi.log'
    $code = (Start-Process msiexec.exe -Wait -PassThru -ArgumentList ($Arguments + '/qn', '/norestart', '/l*v', "`"$log`"")).ExitCode
    if ($code -notin 0, 3010) { Write-Host "msiexec $Arguments -> $code"; Get-Content $log | Select-String 'WixQuietExec|Error|Return value 3' | Select-Object -Last 40 | Out-Host }
    $code -in 0, 3010
}
function Redacts {
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.ToCharArray()
    $key = 'AK' + 'IA' + -join (1..16 | ForEach-Object { $chars | Get-Random })
    $body = Join-Path $env:RUNNER_TEMP 'body.json'
    [IO.File]::WriteAllText($body, "{`"text`": `"the key is $key now`"}")
    # Windows' own curl: it goes by the machine's certificates.
    $said = (& C:\Windows\System32\curl.exe -sS --ssl-no-revoke -m 25 -H 'x-ai-dlp-echo: 1' -H 'content-type: application/json' --data-binary "@$body" https://api.anthropic.com/v1/messages 2>&1) -join ' '
    $ok = $said.Contains('REDACTED') -and -not $said.Contains($key)
    if (-not $ok) { Write-Host "  answer: $($said.Replace($key, 'THE-KEY-ITSELF'))" }
    $ok
}
function Issuer([string]$Site) {
    $tcp = New-Object Net.Sockets.TcpClient
    $tcp.ReceiveTimeout = 15000
    $tcp.Connect(([Net.Dns]::GetHostAddresses($Site) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1), 443)
    $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
    $tls.AuthenticateAsClient($Site)
    $issuer = $tls.RemoteCertificate.Issuer
    $tcp.Close()
    Write-Host "  $Site is certified by $issuer"
    $issuer
}
Check 'the MSI installs' { Msi '/i', "`"$Msi`"" }
Get-Service ai-dlp | Format-List Name, Status, StartType | Out-Host
Check 'nothing is turned yet' { (Issuer 'api.anthropic.com') -notmatch 'ai-dlp' }
Check 'an ordinary user cannot change the settings, nor read the secrets' {
    $folder = (icacls $Conf) -join ' '
    $secrets = ((icacls "$Conf\secrets.txt") + (icacls "$Conf\state")) -join ' '
    $folder -match 'Users:\(OI\)\(CI\)\(RX\)' -and $secrets -notmatch 'BUILTIN.Users'
}
& $Exe on; Check 'it turns on' { $LASTEXITCODE -eq 0 }
if ($LASTEXITCODE -ne 0) { sc.exe query ai-dlp | Out-Host; Get-Content "$Conf\logs\proxy.log" -Tail 40 | Out-Host }
& $Exe status; Check 'status says so' { $LASTEXITCODE -eq 0 }
Check 'a listed site gets ai-dlp''s certificate' { (Issuer 'api.anthropic.com') -match 'ai-dlp' }
Check 'a secret is redacted, with the machine''s own trust' { Redacts }
Check 'a site that is not listed keeps its own certificate' { (Issuer 'example.com') -notmatch 'ai-dlp' }
Check 'a large answer arrives whole' {
    & C:\Windows\System32\curl.exe -sS -L --ssl-no-revoke -m 90 -o "$env:RUNNER_TEMP\big.zip" https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
    (Get-FileHash "$env:RUNNER_TEMP\big.zip").Hash -eq '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
}
Check 'twenty requests at once are all redacted' {
    $jobs = 1..20 | ForEach-Object { Start-Job { & C:\Windows\System32\curl.exe -sS --ssl-no-revoke -m 40 -H 'x-ai-dlp-echo: 1' -H 'content-type: application/json' -d '{"password_hint": "none", "t": "password=Zq7vR2mKx9"}' https://api.anthropic.com/v1/messages } }
    $said = $jobs | Wait-Job -Timeout 90 | Receive-Job
    @($said | Where-Object { $_ -match 'REDACTED' }).Count -eq 20
}
Write-Host '== the program is killed'
Stop-Process -Name ai-dlp -Force; Start-Sleep 6
Check 'it is running again' { Redacts }
Write-Host '== the same MSI again'
Add-Content "$Conf\options.conf" 'pii-email = off'
# The commands of the desktop app.
function Configure([string]$Text) {
    $file = Join-Path $env:RUNNER_TEMP 'changes.txt'
    [IO.File]::WriteAllText($file, $Text)
    # As the app hands it over: these bytes, no line end more.
    $out, $err = "$file.out", "$file.err"
    $ran = Start-Process $Exe -ArgumentList 'configure' -NoNewWindow -Wait -PassThru -RedirectStandardInput $file -RedirectStandardOutput $out -RedirectStandardError $err
    $said = (Get-Content -Raw $out, $err) -join "`n"
    Write-Host "  configure ($($ran.ExitCode)): $said"
    $said
}
function Settings { (& $Exe settings) -join '' | ConvertFrom-Json }
Check 'the settings can be read' { (Settings).pii.Count -eq 8 }
Check 'settings are saved' { (Configure "option pii-iban off`noption scan-memory 512M`n") -match 'saved' }
Check 'they are in effect' { $now = Settings; $now.scanMemory -eq '512M' -and -not ($now.pii | Where-Object name -eq 'iban').on }
Check 'a wrong setting is refused' { (Configure "option pii-iban maybe`n") -match 'nothing was written' }
Check 'the owner is the one who installed' { (Get-Content -Raw "$Conf\owner") -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
Check 'a secret list made anew is closed' {
    Remove-Item "$Conf\secrets.txt"
    'my-made-up-value-0' | & $Exe add-secrets | Out-Host
    $rights = (icacls "$Conf\secrets.txt") -join ' '
    Write-Host "  $rights"; $rights -match 'SYSTEM' -and $rights -notmatch 'BUILTIN.Users'
}
Check 'an updated secret list stays closed' {
    'my-made-up-value-1' | & $Exe add-secrets | Out-Host
    ((icacls "$Conf\secrets.txt") -join ' ') -notmatch 'BUILTIN.Users' -and ((Get-Content "$Conf\secrets.txt") -contains 'my-made-up-value-1')
}
Check 'a new domain gets a certificate that covers it' {
    $said = Configure ("domains {0}`n{1}`n" -f 50, "anthropic.com`nclaude.ai`nexample.org`n".PadRight(50, "`n"))
    $said -match 'ca: new' -and (Settings).uncovered.Count -eq 0 -and (Settings).domains -match 'example.org'
}
Start-Sleep 3
Check 'a secret is redacted with the new certificate' { Redacts }
Check 'the feed says that it is on' {
    $start = New-Object Diagnostics.ProcessStartInfo $Exe, 'widget feed'
    $start.RedirectStandardOutput = $true; $start.UseShellExecute = $false
    $feed = [Diagnostics.Process]::Start($start)
    do { $line = $feed.StandardOutput.ReadLine() } while ($line -eq '')
    $feed.Kill(); $live = $line | ConvertFrom-Json
    Write-Host "  proxy $($live.proxy), routing $($live.firewall), trusted $($live.caTrusted), apps $(($live.recent | Select-Object -First 5).app)"
    $live.proxy -eq 'active' -and $live.firewall -eq 'active' -and $live.caTrusted -and $live.recent.Count -gt 0
}
& $Exe test | Out-Host; Check 'the live test passes' { $LASTEXITCODE -eq 0 }
# A made-up password that no rule would find, in an env file of the user's.
$word = 'plum-' + (Get-Random -Minimum 100000 -Maximum 999999) + '-fig'
New-Item -ItemType Directory -Force "$HOME\work\app", "$HOME\.config\ai-dlp" | Out-Null
"DB_PASSWORD=$word" | Set-Content "$HOME\work\app\.env.production.local"
query.exe session | Out-Host
& $Exe harvest now | Out-Host; Check 'the scan runs as the user' { $LASTEXITCODE -eq 0 }
Check 'it found the value of the env file' { (Get-Content "$Conf\harvested.txt") -contains $word }
Check 'the app opens and stays open' {
    $app = Start-Process 'C:\Program Files\ai-dlp\ai-dlp-app.exe' -PassThru
    Start-Sleep 8
    $open = -not $app.HasExited
    if ($open) { Write-Host "  window: $((Get-Process -Id $app.Id).MainWindowTitle)"; Stop-Process -Id $app.Id -Force } else { Write-Host "  it ended with $($app.ExitCode)" }
    $open
}
Check 'it is in the Start menu' { Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\ai-dlp.lnk" }

Check 'an upgrade installs' { Msi '/i', "`"$Msi`"" }
Check 'it keeps the settings' { (Get-Content "$Conf\options.conf") -contains 'pii-email = off' }
Start-Sleep 3
Check 'it is still on after it' { Redacts }
& $Exe off; Check 'it turns off' { $LASTEXITCODE -eq 0 }
Check 'AI sites are reached directly' { (Issuer 'api.anthropic.com') -notmatch 'ai-dlp' }
Write-Host '== the log'; Get-Content "$Conf\logs\proxy.log" -Tail 25 | Out-Host
Check 'the MSI removes it' { Msi '/x', "`"$Msi`"" }
Check 'nothing is left but the settings' {
    -not (Test-Path 'C:\Program Files\ai-dlp') -and -not (Get-Service ai-dlp -ErrorAction SilentlyContinue) -and -not (Test-Path "$Conf\state") -and
    -not (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -match 'ai-dlp') -and -not (Get-NetFirewallRule -Group 'ai-dlp' -ErrorAction SilentlyContinue)
}
Check 'HTTPS works as before' { (Issuer 'api.anthropic.com') -notmatch 'ai-dlp' }
exit $script:Failed
