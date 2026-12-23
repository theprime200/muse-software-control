# Install muse-software-control into a local .venv, initialize local configs, and create secrets/apps.key.
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $RepoRoot ".venv"
$SecretsDir = Join-Path $RepoRoot "secrets"
$LogsDir = Join-Path $RepoRoot "logs"
$StateDir = Join-Path $RepoRoot "state"
$KeyPath = Join-Path $SecretsDir "apps.key"

New-Item -ItemType Directory -Force -Path $SecretsDir, $LogsDir, "$StateDir\artifacts" | Out-Null

$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($uv) {
    Write-Host "Using uv ($($uv.Source)) to create .venv and install dependencies..."
    & $uv.Source venv $VenvDir
    & $uv.Source pip install --python (Join-Path $VenvDir "Scripts\python.exe") -e $RepoRoot
} else {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if (-not $py) { throw "Neither 'uv' nor 'python' (3.11+) was found on PATH." }
    Write-Host "Using python ($($py.Source)) to create .venv and install dependencies..."
    & $py.Source -m venv $VenvDir
    $venvPy = Join-Path $VenvDir "Scripts\python.exe"
    & $venvPy -m pip install --upgrade pip
    & $venvPy -m pip install -e $RepoRoot
}

foreach ($pair in @(
    @{ Src = "config\policy.example.json"; Dst = "config\policy.json" },
    @{ Src = "config\adapters.example.json"; Dst = "config\adapters.json" }
)) {
    $dstPath = Join-Path $RepoRoot $pair.Dst
    if (-not (Test-Path $dstPath)) {
        Copy-Item (Join-Path $RepoRoot $pair.Src) $dstPath -Force
        Write-Host "Created $($pair.Dst) from template."
    } else {
        Write-Host "Keeping existing $($pair.Dst)."
    }
}

if (-not (Test-Path $KeyPath)) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $key = -join ($bytes | ForEach-Object { $_.ToString("x2") })
    Set-Content -Path $KeyPath -Value $key -Encoding ASCII -NoNewline
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $KeyPath /inheritance:r /grant:r "${me}:F" /grant:r "SYSTEM:F" | Out-Null
    Write-Host "Generated new 64-hex API key at secrets\apps.key (ACL restricted; value not printed)."
} else {
    Write-Host "Keeping existing secrets\apps.key."
}

Write-Host "`nDone! Next steps:"
Write-Host "  1. Edit config\policy.json and config\adapters.json (if enabling MATLAB / Origin / draw.io)."
Write-Host "  2. Run start.bat to launch 127.0.0.1:18002/mcp and verify Bearer auth."
Write-Host "  3. Run scripts\setup-tailscale.ps1 to expose /apps/mcp privately inside your tailnet."
