<#
  Build the Windows installer (x64 MSI), from an Administrator PowerShell:
      powershell -ExecutionPolicy Bypass -File packaging\windows\build-msi.ps1 -OutDir dist

  The runtime is built where it will be installed, C:\Program Files\ai-dlp (a Python
  virtual environment cannot be moved after it is made). Whatever is there on the build
  machine is replaced: build on a CI runner, not on a machine that runs ai-dlp.
  Needs the .NET SDK (for the WiX tool). Downloads are pinned in packaging\runtime.env and
  checked against their release checksums.

  Signing (optional): set WINDOWS_CERT_PFX (path to a .pfx) and WINDOWS_CERT_PASSWORD to
  sign the MSI with signtool; without them it is built unsigned.
#>
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pins = @{}
Get-Content (Join-Path $Root 'packaging\runtime.env') | Where-Object { $_ -match '^\s*([A-Z_]+)=(.*)$' } |
    ForEach-Object { $pins[$Matches[1]] = $Matches[2].Trim() }
$Version = (Select-String -Path (Join-Path $Root 'core\ai_dlp.py') -Pattern '^VERSION = "(.*)"$').Matches[0].Groups[1].Value
$Prefix  = Join-Path $env:ProgramFiles 'ai-dlp'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir  = (Resolve-Path $OutDir).Path
$Msi     = Join-Path $OutDir "ai-dlp-$Version-windows-x64.msi"
$work    = Join-Path $env:TEMP ("ai-dlp-build-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null

function Step($Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Get-Verified([string]$Url, [string]$Sha256, [string]$Dest) {
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Dest
    $have = (Get-FileHash -Algorithm SHA256 -Path $Dest).Hash
    if (-not $Sha256 -or $have -ne $Sha256.ToUpper()) { throw "Checksum mismatch for $Url" }
}
# A small text file (checksums). Read from disk: PowerShell 7 hands back .Content of an
# application/octet-stream download as bytes, not text.
function Get-Text([string]$Url) {
    $f = Join-Path $work ([guid]::NewGuid())
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $f
    Get-Content -Raw -Path $f
}
function Assert-Ok([string]$What) { if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" } }

try {
    Step "uv $($pins.UV_VERSION)"
    $uvZip = 'uv-x86_64-pc-windows-msvc.zip'
    $uvUrl = "https://github.com/astral-sh/uv/releases/download/$($pins.UV_VERSION)"
    $uvSum = ((Get-Text "$uvUrl/$uvZip.sha256").Trim() -split '\s+')[0]
    Get-Verified "$uvUrl/$uvZip" $uvSum (Join-Path $work $uvZip)
    Expand-Archive -Path (Join-Path $work $uvZip) -DestinationPath (Join-Path $work 'uv')
    $uv = Join-Path $work 'uv\uv.exe'

    Step "Python $($pins.PYTHON_VERSION) and mitmproxy $($pins.MITMPROXY_VERSION) in $Prefix"
    if (Test-Path $Prefix) { Remove-Item -Recurse -Force $Prefix }
    New-Item -ItemType Directory -Path $Prefix | Out-Null
    $env:UV_PYTHON_INSTALL_DIR = Join-Path $Prefix 'python'
    $env:UV_CACHE_DIR = Join-Path $work 'uv-cache'
    $env:UV_NO_CONFIG = '1'
    & $uv python install --quiet --managed-python --no-registry --install-dir (Join-Path $Prefix 'python') $pins.PYTHON_VERSION
    Assert-Ok 'uv python install'
    # Build against the real folder (cpython-3.12.N-...), not uv's cpython-3.12-... alias,
    # and drop the alias: it is a directory link, which the MSI cannot hold.
    foreach ($link in Get-ChildItem (Join-Path $Prefix 'python') -Directory | Where-Object { $_.LinkType }) {
        [System.IO.Directory]::Delete($link.FullName, $false)   # the link only, not its target
    }
    $realPy = Get-ChildItem (Join-Path $Prefix 'python') -Directory -Filter 'cpython-*' | Select-Object -First 1
    & $uv venv --quiet --python (Join-Path $realPy.FullName 'python.exe') (Join-Path $Prefix 'venv')
    Assert-Ok 'uv venv'
    $py = Join-Path $Prefix 'venv\Scripts\python.exe'
    & $uv pip install --quiet --compile-bytecode --python $py "mitmproxy==$($pins.MITMPROXY_VERSION)"
    Assert-Ok 'uv pip install mitmproxy'
    # Parts of Python the proxy never uses.
    foreach ($p in 'Lib\idlelib', 'Lib\tkinter', 'Lib\turtledemo', 'Lib\test', 'Lib\ensurepip', 'tcl', 'include',
                   'Lib\site-packages\pip', 'DLLs\_tkinter.pyd', 'DLLs\tcl86t.dll', 'DLLs\tk86t.dll') {
        $full = Join-Path $realPy.FullName $p
        if (Test-Path $full) { Remove-Item -Recurse -Force $full }
    }
    Get-ChildItem (Join-Path $realPy.FullName 'Lib\site-packages') -Filter 'pip-*' -Directory -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force
    foreach ($p in '.cache', '.lock', '.temp') {
        $full = Join-Path $Prefix "python\$p"
        if (Test-Path $full) { Remove-Item -Recurse -Force $full }
    }
    & $py -I -m compileall -q (Join-Path $realPy.FullName 'Lib') | Out-Null
    & (Join-Path $Prefix 'venv\Scripts\mitmdump.exe') --version | Select-Object -First 1
    Assert-Ok 'mitmdump --version'

    Step "gitleaks $($pins.GITLEAKS_VERSION)"
    $glZip = "gitleaks_$($pins.GITLEAKS_VERSION)_windows_x64.zip"
    $glUrl = "https://github.com/gitleaks/gitleaks/releases/download/v$($pins.GITLEAKS_VERSION)"
    $sums  = Get-Text "$glUrl/gitleaks_$($pins.GITLEAKS_VERSION)_checksums.txt"
    $line  = ($sums -split "`n") | Where-Object { $_ -match ([regex]::Escape($glZip) + '\s*$') } | Select-Object -First 1
    if (-not $line) { throw "No checksum listed for $glZip" }
    Get-Verified "$glUrl/$glZip" (($line -split '\s+')[0]) (Join-Path $work $glZip)
    Expand-Archive -Path (Join-Path $work $glZip) -DestinationPath (Join-Path $Prefix 'gitleaks')
    & (Join-Path $Prefix 'gitleaks\gitleaks.exe') version
    Assert-Ok 'gitleaks version'

    Step "Staging ai-dlp $Version"
    $src = Join-Path $Prefix 'src'
    New-Item -ItemType Directory -Path $src | Out-Null
    foreach ($p in 'core', 'windows', 'README.md', 'LICENSE') { Copy-Item -Recurse (Join-Path $Root $p) $src }
    Get-ChildItem $src -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
    $pyVersion = (& $py -I -c 'import platform; print(platform.python_version())').Trim()
    "Python $pyVersion, mitmproxy $($pins.MITMPROXY_VERSION), gitleaks $($pins.GITLEAKS_VERSION) (ai-dlp $Version x64 MSI)" |
        Set-Content -Encoding ascii (Join-Path $Prefix 'bundled.txt')

    Step "WiX $($pins.WIX_VERSION)"
    $wixDir = Join-Path $work 'wix'
    dotnet tool install wix --version $pins.WIX_VERSION --tool-path $wixDir | Out-Null
    Assert-Ok 'dotnet tool install wix'
    $wix = Join-Path $wixDir 'wix.exe'
    & $wix extension add "WixToolset.Util.wixext/$($pins.WIX_VERSION)" | Out-Null
    Assert-Ok 'wix extension add'

    Step 'MSI'
    # Run on upgrade, before the old files are replaced (see ai-dlp.wxs).
    $stop = @'
Stop-ScheduledTask -TaskName 'ai-dlp proxy' -ErrorAction SilentlyContinue
$p = Join-Path $env:ProgramFiles 'ai-dlp'
Get-Process -Name mitmdump -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$p\*" } | Stop-Process -Force
'@
    $stopB64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($stop))
    & $wix build -arch x64 -ext "WixToolset.Util.wixext" `
        -d "Version=$Version" -d "PayloadDir=$Prefix" -d "StopCommand=$stopB64" `
        -o $Msi (Join-Path $PSScriptRoot 'ai-dlp.wxs')
    Assert-Ok 'wix build'

    if ($env:WINDOWS_CERT_PFX) {
        Step 'Signing'
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
            Sort-Object FullName -Descending | Select-Object -First 1
        & $signtool.FullName sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 `
            /f $env:WINDOWS_CERT_PFX /p $env:WINDOWS_CERT_PASSWORD $Msi
        Assert-Ok 'signtool sign'
    } else {
        Write-Host 'NOTE: not signed (WINDOWS_CERT_PFX not set); SmartScreen will warn.'
    }
    Get-Item $Msi | Format-Table Name, Length
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
