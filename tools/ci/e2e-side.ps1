# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
# One side of a Windows e2e job (e2e-windows.yml): SIDE=baseline runs every selected scenario without
# the guard, SIDE=guarded the same scenarios through it. Two steps, so the job shows "1. without the
# guard" and "2. through the guard" one after the other, and the second runs only after the first.
# Env: FEATURE, SIDE, DIR, PATHS_QUICK, PATHS_LONG, JAVA_HOME; MEBET_RESULTS for the run summary.
$ErrorActionPreference = 'Stop'
$select = $env:FEATURE
$extra = @()
if ($env:FEATURE -match '^paths-(\w+)-(quick|long)$') {
    $extra = @('--paths', $Matches[1])
    $select = if ($Matches[2] -eq 'quick') { $env:PATHS_QUICK } else { $env:PATHS_LONG }
}
if ($env:FEATURE -eq 'dev_mode') { $extra = @('--expect-dev-mode') }
# The guarded step also takes tests that have no side of their own (test_paths.py).
$side = if ($env:SIDE -eq 'baseline') { 'baseline' } else { 'not baseline' }
python -m pytest tests/e2e -v -rP --no-header --no-skip -k "($select) and $side" `
    --guard "$pwd\guard\$env:DIR\MebetGuard.exe" --java "$env:JAVA_HOME" `
    --untrusted-native "$pwd\fixtures\mebet_fake_cheat.dll" @extra
$code = $LASTEXITCODE
if ($code -eq 5) {  # nothing selected on this side: nothing to prove here, not a failure
    Write-Host "::notice::no $env:SIDE tests selected for $env:FEATURE"
    exit 0
}
exit $code
