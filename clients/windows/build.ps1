# Builds the Allotrope Windows client:
#   - Rust atp.exe helper (locked release build)
#   - Wintun DLL (pinned 0.14.1 from wintun.net)
#   - Tauri app + NSIS installer + portable ZIP + SHA-256
# Requirements: Rust stable (MSVC target), Node.js + @tauri-apps/cli (or cargo-tauri).
$ErrorActionPreference = 'Stop'

$HERE = Split-Path -Parent $MyInvocation.MyCommand.Path
$ROOT = (Resolve-Path (Join-Path $HERE '../..')).Path
$RES = Join-Path $HERE 'src-tauri/resources'
$DIST = Join-Path $HERE 'dist'
$WINTUN_URL = 'https://www.wintun.net/builds/wintun-0.14.1.zip'

New-Item -ItemType Directory -Force -Path $RES, $DIST | Out-Null

if (-not (Test-Path (Join-Path $RES 'wintun.dll'))) {
    Write-Host '==> downloading Wintun 0.14.1'
    $tmp = Join-Path $env:TEMP ("wintun-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zip = Join-Path $tmp 'wintun.zip'
        Invoke-WebRequest -Uri $WINTUN_URL -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        Copy-Item (Join-Path $tmp 'wintun/bin/amd64/wintun.dll') (Join-Path $RES 'wintun.dll') -Force
        Copy-Item (Join-Path $tmp 'wintun/LICENSE.txt') (Join-Path $RES 'wintun-LICENSE.txt') -Force
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
if (-not (Test-Path (Join-Path $RES 'wintun-LICENSE.txt'))) {
    # Keep the license next to the binary even if wintun.dll was supplied manually.
    $lic = Join-Path $HERE 'src-tauri/resources/wintun-LICENSE.txt'
    if (-not (Test-Path $lic)) {
        Write-Warning 'wintun-LICENSE.txt is missing'
    }
}

Write-Host '==> building atp.exe (Windows helper + CLI)'
Push-Location $ROOT
try {
    cargo build --release --locked -p atp-cli --bin atp
    if ($LASTEXITCODE -ne 0) { throw 'cargo build atp failed' }
    Copy-Item (Join-Path $ROOT 'target/release/atp.exe') (Join-Path $RES 'atp.exe') -Force
} finally {
    Pop-Location
}

Write-Host '==> building Allotrope Tauri app and NSIS installer'
$tauri = Get-Command tauri -ErrorAction SilentlyContinue
Push-Location (Join-Path $HERE 'src-tauri')
try {
    if ($tauri) {
        & tauri build --bundles nsis
    } else {
        & cargo tauri build --bundles nsis
    }
    if ($LASTEXITCODE -ne 0) { throw 'tauri build failed' }
} finally {
    Pop-Location
}

$nsisDir = Join-Path $HERE 'src-tauri/target/release/bundle/nsis'
$setup = Get-ChildItem -Path $nsisDir -Filter '*-setup.exe' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $setup) { throw "NSIS installer not found in $nsisDir" }

$setupOut = Join-Path $DIST 'Allotrope-Windows-x64-setup.exe'
Copy-Item $setup.FullName $setupOut -Force
$hash = (Get-FileHash $setupOut -Algorithm SHA256).Hash.ToLower()
Set-Content -Path (Join-Path $DIST 'Allotrope-Windows-x64-setup.exe.sha256') `
    -Value "$hash  Allotrope-Windows-x64-setup.exe" -Encoding ascii

$exeCandidates = @(
    (Join-Path $HERE 'src-tauri/target/release/Allotrope.exe'),
    (Join-Path $HERE 'src-tauri/target/release/allotrope-windows.exe')
)
$exe = $exeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { throw 'release Allotrope.exe not found' }

Write-Host '==> packaging portable ZIP'
$stage = Join-Path $HERE 'build/portable'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item $exe (Join-Path $stage 'Allotrope.exe')
Copy-Item (Join-Path $RES 'atp.exe') (Join-Path $stage 'atp.exe')
Copy-Item (Join-Path $RES 'wintun.dll') (Join-Path $stage 'wintun.dll')
Copy-Item (Join-Path $RES 'install-helper.ps1') (Join-Path $stage 'install-helper.ps1')
if (Test-Path (Join-Path $RES 'wintun-LICENSE.txt')) {
    Copy-Item (Join-Path $RES 'wintun-LICENSE.txt') (Join-Path $stage 'wintun-LICENSE.txt')
}
$portableZip = Join-Path $DIST 'Allotrope-Windows-x64-portable.zip'
Remove-Item -Force $portableZip -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $portableZip -CompressionLevel Optimal
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue

Write-Host "built installer: $setupOut ($(('{0:N1}' -f ((Get-Item $setupOut).Length / 1MB))) MB)"
Write-Host "built portable:  $portableZip ($(('{0:N1}' -f ((Get-Item $portableZip).Length / 1MB))) MB)"
Write-Host "sha256: $hash"
