# Build (if needed) and run muvdump. With no args it runs `auto`.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $here 'target\release\muvdump.exe'
if (-not (Test-Path $exe)) {
    & (Join-Path $here 'build.ps1')
}
if ($args.Count -eq 0) { $args = @('auto') }
& $exe @args
exit $LASTEXITCODE