# Smoke test for the Windows helper service: installs it elevated (when the
# runner is already admin), talks JSON over the named pipe, and cleans up.
param(
    [string]$SourceDir = (Join-Path $PSScriptRoot '../src-tauri/resources')
)

$ErrorActionPreference = 'Stop'
$SourceDir = (Resolve-Path $SourceDir).Path
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Not running elevated; skipping helper service smoke test.'
    exit 0
}

$serviceName = 'AllotropeHelper'
$installer = Join-Path $SourceDir 'install-helper.ps1'
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer -SourceDir $SourceDir
    if ($LASTEXITCODE -ne 0) { throw "install-helper.ps1 failed with exit code $LASTEXITCODE" }

    $svc = Get-Service -Name $serviceName -ErrorAction Stop
    Write-Host "service status: $($svc.Status)"
    if ($svc.Status -ne 'Running') { throw "service is $($svc.Status), expected Running" }

    $response = $null
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        try {
            $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(
                '.', 'allotrope-helper', [System.IO.Pipes.PipeDirection]::InOut
            )
            try {
                $pipe.Connect(3000)
                $writer = New-Object System.IO.StreamWriter($pipe)
                $writer.AutoFlush = $true
                $writer.WriteLine('{"cmd":"status"}')
                $reader = New-Object System.IO.StreamReader($pipe)
                $line = $reader.ReadLine()
                $writer.Dispose()
                $reader.Dispose()
                if (-not $line) { throw 'empty response from helper' }
                $response = $line | ConvertFrom-Json
                break
            } finally {
                $pipe.Dispose()
            }
        } catch {
            if ($attempt -eq 19) { throw }
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $response.ok) { throw "helper status returned not ok: $($response | ConvertTo-Json -Compress)" }
    Write-Host "helper pipe ok: version=$($response.version) state=$($response.status.state)"
    if (-not $response.version) { throw 'helper response has no version' }
} finally {
    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Milliseconds 300
    Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Allotrope') -ErrorAction SilentlyContinue
}
