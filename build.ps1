# Builds muvdump into a local target dir (the machine has a global
# CARGO_TARGET_DIR pointing at another project, so we override it here).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:CARGO_TARGET_DIR = Join-Path $here 'target'
Push-Location $here
try {
    cargo build --release @args
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host ("built: " + (Join-Path $here 'target\release\muvdump.exe'))
} finally {
    Pop-Location
}