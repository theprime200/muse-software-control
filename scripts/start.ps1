# Start muse-software-control on 127.0.0.1:18002 and verify 401/200 Bearer authentication.
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 18002
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$KeyPath = Join-Path $RepoRoot "secrets\apps.key"
$StateDir = Join-Path $RepoRoot "state"
$LogsDir = Join-Path $RepoRoot "logs"
$PidFile = Join-Path $StateDir "server.pid"

if (-not (Test-Path $VenvPy)) { throw "Virtualenv not found. Run scripts\install.ps1 first." }
if (-not (Test-Path $KeyPath)) { throw "API key not found at $KeyPath. Run scripts\install.ps1 first." }

New-Item -ItemType Directory -Force -Path $StateDir, $LogsDir | Out-Null

$existing = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing) {
    Write-Host "Port $Port already listening (PID $($existing.OwningProcess))."
} else {
    $args = @("-m", "muse_software_control", "--transport", "streamable-http", "--host", $BindHost, "--port", "$Port", "--key-file", $KeyPath)
    $p = Start-Process -FilePath $VenvPy -ArgumentList $args -WorkingDirectory $RepoRoot -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $LogsDir "server.out.log") `
        -RedirectStandardError (Join-Path $LogsDir "server.err.log")
    Set-Content -Path $PidFile -Value "$($p.Id)" -Encoding ASCII
    Write-Host "Starting muse-software-control (PID $($p.Id)) on ${BindHost}:${Port}..."

    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { break }
        Start-Sleep -Milliseconds 500
    }
}

$key = (Get-Content $KeyPath -Raw).Trim()
$bodyFile = Join-Path $StateDir "mcp-init.json"
Set-Content -Path $bodyFile -Value '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"preflight","version":"1.0"}}}' -Encoding ASCII -NoNewline
$curl = Join-Path $env:SystemRoot "System32\curl.exe"

function Test-Init([string]$Token) {
    $cargs = @("-s", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10",
               "-X", "POST", "http://${BindHost}:${Port}/mcp",
               "-H", "Accept: application/json, text/event-stream",
               "-H", "Content-Type: application/json",
               "--data-binary", "@$bodyFile")
    if ($Token) { $cargs += @("-H", "Authorization: Bearer $Token") }
    return (& $curl @cargs 2>$null | Select-Object -Last 1)
}

$noKey = Test-Init $null
$wrongKey = Test-Init "wrong-key-for-test"
$okKey = Test-Init $key
Write-Host "Auth check: no-key=$noKey wrong-key=$wrongKey correct-key=$okKey"
if ($noKey -eq "401" -and $wrongKey -eq "401" -and $okKey -match "^2") {
    Write-Host "OK: muse-software-control is running on http://${BindHost}:${Port}/mcp"
} else {
    Write-Host "WARNING: Unexpected auth check result. Inspect logs\server.err.log"
    exit 1
}
