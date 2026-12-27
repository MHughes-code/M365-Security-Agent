#requires -Version 7.0
$ErrorActionPreference = 'Stop'
$root = & git rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { throw 'Run the installer in the publishing clone.' }
$hook = Join-Path $root 'scripts/hooks/pre-push'
if (-not (Test-Path -LiteralPath $hook -PathType Leaf)) { throw 'Publishing hook is missing.' }
if (-not $IsWindows) {
    & chmod +x -- $hook
    if ($LASTEXITCODE -ne 0) { throw 'Could not make the publishing hook executable.' }
}
& git -C $root config --local core.hooksPath scripts/hooks
if ($LASTEXITCODE -ne 0) { throw 'Could not install the publishing hook.' }
