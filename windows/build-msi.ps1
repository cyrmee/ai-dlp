<#
  Builds dist\ai-dlp-VERSION-windows-x64.msi. Needs Rust, the MSVC build tools and the .NET SDK
  (for WiX). Not signed: that needs a code-signing certificate.
#>
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Pins = @{}
Get-Content (Join-Path $Root 'packaging\runtime.env') | Where-Object { $_ -match '^(\w+)=(.*)$' } | ForEach-Object { $Pins[$Matches[1]] = $Matches[2] }
$Version = [regex]::Match((Get-Content -Raw (Join-Path $Root 'scan\src\engine.rs')), 'pub const VERSION: &str = "([\d.]+)"').Groups[1].Value
if (-not $Version) { throw 'no VERSION in scan\src\engine.rs' }
function Assert-Ok([string]$What) { if ($LASTEXITCODE -ne 0) { throw "$What failed ($LASTEXITCODE)" } }

# The C runtime inside the program: it runs on a Windows without Visual C++'s.
$env:RUSTFLAGS = '-C target-feature=+crt-static'
Push-Location (Join-Path $Root 'ai-dlp')
cargo build --locked --release --target x86_64-pc-windows-msvc; Assert-Ok 'cargo build'
Pop-Location
Push-Location (Join-Path $Root 'app')
cargo build --locked --release --target x86_64-pc-windows-msvc; Assert-Ok 'cargo build (the app)'
Pop-Location

$Work = Join-Path $env:TEMP "ai-dlp-msi-$([guid]::NewGuid())"
$Files = Join-Path $Work 'files'
$Dist = Join-Path $Root 'dist'
New-Item -ItemType Directory -Force -Path $Files, $Dist | Out-Null
try {
    $zip = Join-Path $Work 'windivert.zip'
    Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://github.com/basil00/WinDivert/releases/download/v$($Pins.WINDIVERT_VERSION)/WinDivert-$($Pins.WINDIVERT_VERSION)-A.zip"
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $Pins.WINDIVERT_SHA256) { throw 'WinDivert is not the file it should be' }
    Expand-Archive $zip $Work
    $divert = Join-Path $Work "WinDivert-$($Pins.WINDIVERT_VERSION)-A"
    Copy-Item (Join-Path $divert 'x64\WinDivert.dll'), (Join-Path $divert 'x64\WinDivert64.sys') $Files
    $signed = Get-AuthenticodeSignature (Join-Path $Files 'WinDivert64.sys')
    if ($signed.Status -ne 'Valid') { throw "the WinDivert driver's signature: $($signed.Status)" }
    Copy-Item (Join-Path $divert 'LICENSE') (Join-Path $Files 'LICENSE.WinDivert.txt')
    Copy-Item (Join-Path $Root 'core\gitleaks\LICENSE') (Join-Path $Files 'LICENSE.gitleaks.txt')
    Copy-Item (Join-Path $Root 'ai-dlp\target\x86_64-pc-windows-msvc\release\ai-dlp.exe'), (Join-Path $Root 'app\target\x86_64-pc-windows-msvc\release\ai-dlp-app.exe'), (Join-Path $Root 'core\domains.txt'),
        (Join-Path $Root 'core\gitleaks.toml'), (Join-Path $PSScriptRoot 'install.ps1'), (Join-Path $PSScriptRoot 'uninstall.ps1') $Files

    $tool = Join-Path $Work 'wix'
    dotnet tool install wix --version $Pins.WIX_VERSION --tool-path $tool; Assert-Ok 'installing WiX'
    Push-Location $Work
    & "$tool\wix.exe" extension add "WixToolset.Util.wixext/$($Pins.WIX_VERSION)"; Assert-Ok 'its extension'
    $out = Join-Path $Dist "ai-dlp-$Version-windows-x64.msi"
    & "$tool\wix.exe" build -arch x64 -ext WixToolset.Util.wixext -d "Version=$Version" -d "Files=$Files" -d "Icon=$(Join-Path $Root 'app\icon.ico')" -pdbtype none -o $out (Join-Path $PSScriptRoot 'ai-dlp.wxs')
    Assert-Ok 'wix build'
    Pop-Location
    Get-FileHash $out | Format-List
} finally { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
