# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
# Build Windows guard variants for x64, x86 and arm64 at once: build-win.ps1 for each kind x arch, a
# process of its own, into stage/<kind>/<arch>/<dir> and stage/<kind>/<arch>/symbols — the layout of
# that arch's artifact. A configure and a link are single-threaded, so while one build is in them the
# others compile. Each build's log is printed in a group of its own once all have finished; any that
# failed fails the step.
#   build-win-all.ps1 -Kind release,devtest [-Ninja] [-Launcher sccache]
param(
  [Parameter(Mandatory = $true)][ValidateSet('release', 'test', 'devtest')][string[]]$Kind,
  [switch]$Ninja,          # see build-win.ps1
  [string]$Launcher = ''   # see build-win.ps1
)
$ErrorActionPreference = 'Stop'
$archs = @(
  @{ arch = 'x64';   platform = 'x64';   dir = 'x86-64-mustdie' },
  @{ arch = 'x86';   platform = 'Win32'; dir = 'x86-mustdie' },
  @{ arch = 'arm64'; platform = 'ARM64'; dir = 'arm64-mustdie' }
)
$logs = New-Item -ItemType Directory -Force "logs/build-win"
$shell = (Get-Process -Id $PID).Path  # the same PowerShell this script runs in (pwsh on CI)
# The cache's server first, once: six builds starting it at the same moment race for its port.
if ($Launcher -eq 'sccache') { & sccache --start-server | Out-Null }
$summary = $env:GITHUB_STEP_SUMMARY
$started = foreach ($k in $Kind) {
  foreach ($a in $archs) {
    $name = "$k-$($a.arch)"
    # A summary file of its own for each: processes appending to one file at once fail on its lock.
    if ($summary) { $env:GITHUB_STEP_SUMMARY = Join-Path $logs.FullName "summary-$name.md" }
    $argv = @('-NoProfile', '-File', 'tools/ci/build-win.ps1', '-Platform', $a.platform, '-Kind', $k,
              '-Dir', $a.dir, '-Dist', "stage/$k/$($a.arch)")
    if ($Ninja) { $argv += '-Ninja' }
    if ($Launcher) { $argv += @('-Launcher', $Launcher) }
    $p = Start-Process $shell -NoNewWindow -PassThru -ArgumentList $argv `
      -RedirectStandardOutput (Join-Path $logs.FullName "$name.log") `
      -RedirectStandardError (Join-Path $logs.FullName "$name.err")
    $null = $p.Handle  # keeps ExitCode readable once the process has ended
    @{ name = $name; p = $p }
  }
}
$env:GITHUB_STEP_SUMMARY = $summary
$failed = @()
foreach ($s in $started) {
  $s.p.WaitForExit()
  $seconds = [int]($s.p.ExitTime - $s.p.StartTime).TotalSeconds
  Write-Host "::group::windows $($s.name) - exit $($s.p.ExitCode), $seconds s"
  Get-Content (Join-Path $logs.FullName "$($s.name).log"), (Join-Path $logs.FullName "$($s.name).err") -ErrorAction Ignore
  Write-Host "::endgroup::"
  if ($s.p.ExitCode -ne 0) {
    Write-Host "::error::windows $($s.name) build failed (exit $($s.p.ExitCode)); its log is in the group above"
    $failed += $s.name
  }
  $part = Join-Path $logs.FullName "summary-$($s.name).md"
  if ($summary -and (Test-Path $part)) { Get-Content $part -Encoding utf8 | Add-Content -Path $summary -Encoding utf8 }
}
if ($failed) { throw "build failed: $($failed -join ', ')" }
