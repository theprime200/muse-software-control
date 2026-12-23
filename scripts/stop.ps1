# Stop muse-software-control and any leftover child adapter ports (3335, 3002).
param(
    [int]$Port = 18002
)
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $RepoRoot "state\server.pid"

if (Test-Path $PidFile) {
    $savedPid = (Get-Content $PidFile -Raw).Trim()
    if ($savedPid -match '^\d+$') {
        Write-Host "Stopping process tree PID $savedPid..."
        & taskkill /PID $savedPid /T /F 2>&1 | Out-Null
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
}

foreach ($p in @($Port, 3335, 3002)) {
    $listeners = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue
    foreach ($l in $listeners) {
        Write-Host "Stopping listener on port $p (PID $($l.OwningProcess))..."
        & taskkill /PID $l.OwningProcess /T /F 2>&1 | Out-Null
    }
}
Write-Host "Stopped."
