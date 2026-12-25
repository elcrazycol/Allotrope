# Installs/updates the privileged Allotrope helper as a Windows service.
# Invoked elevated by the app (UAC) with -SourceDir pointing to the folder
# containing atp.exe and wintun.dll.
param(
    [string]$SourceDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Allotrope helper installation requires administrator privileges.'
    exit 1
}

$serviceName = 'AllotropeHelper'
$pipeName = '\\.\pipe\allotrope-helper'
$installDir = Join-Path $env:ProgramFiles 'Allotrope'
$atpSource = Join-Path $SourceDir 'atp.exe'
$dllSource = Join-Path $SourceDir 'wintun.dll'

if (-not (Test-Path -LiteralPath $atpSource)) {
    Write-Error "atp.exe not found in $SourceDir"
    exit 1
}
if (-not (Test-Path -LiteralPath $dllSource)) {
    Write-Error "wintun.dll not found in $SourceDir"
    exit 1
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        try { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue } catch {}
        for ($i = 0; $i -lt 50; $i++) {
            $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if (-not $svc -or $svc.Status -eq 'Stopped') { break }
            Start-Sleep -Milliseconds 100
        }
    }
    # Give the SCM a moment to release the old binary.
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Milliseconds 600
}

New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$destAtp = Join-Path $installDir 'atp.exe'
$destDll = Join-Path $installDir 'wintun.dll'
$destLicense = Join-Path $installDir 'wintun-LICENSE.txt'
$licenseSource = Join-Path $SourceDir 'wintun-LICENSE.txt'

for ($attempt = 0; $attempt -lt 10; $attempt++) {
    try {
        Copy-Item -LiteralPath $atpSource -Destination $destAtp -Force
        Copy-Item -LiteralPath $dllSource -Destination $destDll -Force
        if (Test-Path -LiteralPath $licenseSource) {
            Copy-Item -LiteralPath $licenseSource -Destination $destLicense -Force
        }
        break
    } catch {
        if ($attempt -eq 9) { throw }
        Start-Sleep -Milliseconds 300
    }
}

$binaryPath = '"' + $destAtp + '" helper --service --socket ' + $pipeName
New-Service -Name $serviceName `
    -BinaryPathName $binaryPath `
    -StartupType Automatic `
    -DisplayName 'Allotrope VPN Helper' `
    -Description 'Privileged Allotrope helper: Wintun tunnel, routes and DNS.' | Out-Null

& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/60000 | Out-Null

try {
    Start-Service -Name $serviceName
} catch {
    Write-Error "Cannot start AllotropeHelper: $($_.Exception.Message)"
    exit 1
}

$running = $false
for ($i = 0; $i -lt 60; $i++) {
    $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { $running = $true; break }
    Start-Sleep -Milliseconds 100
}
if (-not $running) {
    Write-Error 'AllotropeHelper did not reach the Running state.'
    exit 1
}
exit 0
