$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "uv is required. Install it from https://docs.astral.sh/uv/getting-started/installation/"
    exit 1
}

Write-Host "`n[1/2] Installing/verifying locked Python dependencies..."
uv sync --locked
if ($LASTEXITCODE -ne 0) {
    Write-Error "Dependency installation failed."
    exit $LASTEXITCODE
}

Write-Host "`n[2/2] Starting VoiceGuard sample evaluation..."
uv run --locked python scripts/run_demo.py
if ($LASTEXITCODE -ne 0) {
    Write-Error "VoiceGuard demo failed."
    exit $LASTEXITCODE
}
