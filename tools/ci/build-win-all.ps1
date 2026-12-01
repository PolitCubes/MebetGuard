# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
# Build one Windows guard variant for x64, x86 and arm64 at once: build-win.ps1 for each, a process of
# its own, into stage/<arch>/<dir> and stage/<arch>/symbols — the layout of that arch's artifact. A
# configure and a link are single-threaded, so while one build is in them another compiles. Each
# build's log is printed in a group of its own once all three have finished; any that failed fails
# the step.
param(
  [Parameter(Mandatory = $true)][ValidateSet('release', 'test', 'devtest')][string]$Kind
)
$ErrorActionPreference = 'Stop'
$archs = @(
  @{ arch = 'x64';   platform = 'x64';   dir = 'x86-64-mustdie' },
  @{ arch = 'x86';   platform = 'Win32'; dir = 'x86-mustdie' },
  @{ arch = 'arm64'; platform = 'ARM64'; dir = 'arm64-mustdie' }
)
$logs = New-Item -ItemType Directory -Force "logs/build-$Kind"
$shell = (Get-Process -Id $PID).Path  # the same PowerShell this script runs in (pwsh on CI)
$summary = $env:GITHUB_STEP_SUMMARY
$started = foreach ($a in $archs) {
  # A summary file of its own for each: three processes appending to one file at once fail on its lock.
  if ($summary) { $env:GITHUB_STEP_SUMMARY = Join-Path $logs.FullName "summary-$($a.arch).md" }
  $p = Start-Process $shell -NoNewWindow -PassThru `
    -ArgumentList @('-NoProfile', '-File', 'tools/ci/build-win.ps1', '-Platform', $a.platform, '-Kind', $Kind,
                    '-Dir', $a.dir, '-Dist', "stage/$($a.arch)") `
    -RedirectStandardOutput (Join-Path $logs.FullName "$($a.arch).log") `
    -RedirectStandardError (Join-Path $logs.FullName "$($a.arch).err")
  $null = $p.Handle  # keeps ExitCode readable once the process has ended
  @{ a = $a; p = $p }
}
$env:GITHUB_STEP_SUMMARY = $summary
$failed = @()
foreach ($s in $started) {
  $s.p.WaitForExit()
  $seconds = [int]($s.p.ExitTime - $s.p.StartTime).TotalSeconds
  Write-Host "::group::windows $($s.a.arch) $Kind - exit $($s.p.ExitCode), $seconds s"
  Get-Content (Join-Path $logs.FullName "$($s.a.arch).log"), (Join-Path $logs.FullName "$($s.a.arch).err") -ErrorAction Ignore
  Write-Host "::endgroup::"
  if ($s.p.ExitCode -ne 0) {
    Write-Host "::error::windows $($s.a.arch) $Kind build failed (exit $($s.p.ExitCode)); its log is in the group above"
    $failed += $s.a.arch
  }
  $part = Join-Path $logs.FullName "summary-$($s.a.arch).md"
  if ($summary -and (Test-Path $part)) { Get-Content $part -Encoding utf8 | Add-Content -Path $summary -Encoding utf8 }
}
if ($failed) { throw "build failed: $($failed -join ', ')" }
