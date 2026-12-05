# Build into this project's target directory, independent of global Cargo settings.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
cargo build --release --locked --manifest-path (Join-Path $here 'Cargo.toml') --target-dir (Join-Path $here 'target') @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host ("built: " + (Join-Path $here 'target\release\muvdump.exe'))
