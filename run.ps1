# Incrementally rebuild before running, so source updates never launch a stale exe.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $here 'target\release\muvdump.exe'
cargo build --release --locked --manifest-path (Join-Path $here 'Cargo.toml') --target-dir (Join-Path $here 'target')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $exe @args
exit $LASTEXITCODE
