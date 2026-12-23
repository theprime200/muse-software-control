# Expose muse-software-control privately inside your Tailscale tailnet (NEVER uses Funnel).
param(
    [int]$Port = 18002,
    [string]$Path = "/apps",
    [switch]$RegisterAutostart
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PolicyPath = Join-Path $RepoRoot "config\policy.json"

$ts = Get-Command tailscale -ErrorAction SilentlyContinue
if (-not $ts) {
    throw "tailscale CLI not found. Install Tailscale from https://tailscale.com/download/windows and log in first."
}

$statusJson = & $ts.Source status --json
$status = $statusJson | ConvertFrom-Json
if ($status.BackendState -ne "Running") {
    throw "Tailscale is not Running (state: $($status.BackendState)). Run 'tailscale up' first."
}

$dnsName = $status.Self.DNSName.TrimEnd(".")
Write-Host "Detected Tailscale MagicDNS host: $dnsName"

if (Test-Path $PolicyPath) {
    $policy = Get-Content $PolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $hosts = @($policy.allowed_hosts)
    foreach ($candidate in @($dnsName, "${dnsName}:443")) {
        if ($hosts -notcontains $candidate) { $hosts += $candidate }
    }
    $policy.allowed_hosts = $hosts
    $policy | ConvertTo-Json -Depth 20 | Set-Content -Path $PolicyPath -Encoding UTF8
    Write-Host "Updated config\policy.json allowed_hosts with $dnsName"
}

Write-Host "Publishing $Path -> http://127.0.0.1:$Port via Tailscale Serve (tailnet only)..."
& $ts.Source serve --bg --https=443 --set-path=$Path "http://127.0.0.1:$Port"
$serveOut = & $ts.Source serve status 2>&1
$serveOut | ForEach-Object { Write-Host "  $_" }
if (($serveOut -join "`n") -match "Funnel") {
    throw "WARNING: Funnel detected in Tailscale Serve status! Aborting — this plugin must stay tailnet-only."
}

Write-Host "`nEndpoint (tailnet only): https://${dnsName}${Path}/mcp"
Write-Host "Auth: Bearer Token (enter secrets\apps.key in Muse's secure credential dialog; never paste it in chat)."

if ($RegisterAutostart) {
    $startScript = Join-Path $RepoRoot "scripts\start.ps1"
    $action = New-ScheduledTaskAction -Execute "powershell.exe" `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$startScript`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $trigger.Delay = "PT30S"
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2) `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "Muse Software Control" -Action $action -Trigger $trigger -Settings $settings `
        -Description "Start muse-software-control MCP server on logon (127.0.0.1:$Port)." -Force | Out-Null
    Write-Host "Registered logon scheduled task: 'Muse Software Control'."
}
