# Read-only status check for muse-software-control.
param(
    [int]$Port = 18002
)
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$KeyPath = Join-Path $RepoRoot "secrets\apps.key"
$AuditPath = Join-Path $RepoRoot "logs\software-control-audit.jsonl"

$conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
$status = if ($conn) { "UP (PID $($conn.OwningProcess))" } else { "DOWN" }
$keyState = if (Test-Path $KeyPath) { "present" } else { "MISSING" }
Write-Host "=== muse-software-control Status ==="
Write-Host "  Port ${Port}: $status"
Write-Host "  API Key (secrets\apps.key): $keyState"

foreach ($p in 3335, 3002) {
    $c = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    $s = if ($c) { "LISTENING (PID $($c.OwningProcess))" } else { "idle" }
    Write-Host "  draw.io port ${p}: $s"
}

$ts = Get-Command tailscale -ErrorAction SilentlyContinue
if ($ts) {
    Write-Host "`n=== Tailscale Serve Status ==="
    & $ts.Source serve status 2>&1
}

Write-Host "`n=== Recent Audit Entries (last 5) ==="
if (Test-Path $AuditPath) {
    Get-Content $AuditPath -Tail 5 -Encoding UTF8
} else {
    Write-Host "  (no audit entries yet)"
}
