# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
# Build and package one Windows guard variant. One call per build step so every instance is a
# separate, visible step in the single "windows" job.
param(
  [Parameter(Mandatory = $true)][ValidateSet('x64', 'Win32', 'ARM64')][string]$Platform,
  [Parameter(Mandatory = $true)][ValidateSet('release', 'test', 'devtest')][string]$Kind,
  [Parameter(Mandatory = $true)][string]$Dir,  # x86-64-mustdie | x86-mustdie | arm64-mustdie
  [string]$Dist = '',  # output root, dist/<kind> by default; build-win-all.ps1 gives each arch its own
  # Ninja in the arch's developer environment (vcvarsall) instead of the Visual Studio generator, with
  # debug info inside the objects (/Z7): what a compiler cache needs. -Launcher: the cache (sccache).
  [switch]$Ninja,
  [string]$Launcher = ''
)
$ErrorActionPreference = 'Stop'
$b = "build/$Dir-$Kind"
# GlitchTip DSNs (CMake reads them from the environment) go into release builds only: a job that builds
# both kinds passes them to every build, and a dev build is never shipped and must report nothing.
if ($Kind -ne 'release') { Remove-Item env:MEBET_ERRORS_DSN, env:MEBET_REPORTS_DSN -ErrorAction Ignore }
# The headers must be the target arch's own: a 64-bit JDK's jni.h on an x86 build declares JNICALL
# empty, and then every JNI/JVMTI callback (Agent_OnLoad included) is __cdecl where the 32-bit JVM
# calls __stdcall — the process dies in the VM before it starts.
#
# The JDK for the arch, first one whose PE machine type is the target's: JAVA_HOME, the image's own
# JAVA_HOME_<version>_<ARCH> variables, the tool cache, the machine. Nothing is trusted by its name
# (the image preinstalls a 64-bit JDK and may point JAVA_HOME at it).
function Jdk-Machine([string]$jdk) {
  $exe = Join-Path $jdk 'bin\java.exe'
  if (-not (Test-Path $exe)) { return 0 }
  $bytes = [System.IO.File]::ReadAllBytes($exe)
  $pe = [BitConverter]::ToInt32($bytes, 0x3c)
  return [BitConverter]::ToUInt16($bytes, $pe + 4)  # 0x14c x86, 0x8664 x64, 0xaa64 arm64
}
$want = @{ 'x64' = 0x8664; 'Win32' = 0x14c; 'ARM64' = 0xaa64 }[$Platform]
$candidates = @()
# The image's own JAVA_HOME_<version>_<ARCH> variables and a setup-java JDK: JAVA_HOME may be
# anything, including a 64-bit JDK the image preinstalls in its tool cache.
$suffix = @{ 'x64' = 'X64'; 'Win32' = 'X86'; 'ARM64' = 'ARM64' }[$Platform]
# setup-java names arm64 AARCH64 (JAVA_HOME_17_AARCH64, its tool-cache folder aarch64).
$names = @{ 'x64' = 'X64'; 'Win32' = 'X86'; 'ARM64' = 'ARM64|AARCH64' }[$Platform]
if ($env:JAVA_HOME) { $candidates += $env:JAVA_HOME }
$candidates += @(Get-ChildItem env: | Where-Object { $_.Name -match "^JAVA_HOME_\d+_($names)$" } | ForEach-Object Value)
# The tool cache: "<vendor>\<version>\<arch>".
$candidates += @(Get-ChildItem "$env:RUNNER_TOOL_CACHE\Java*\*\*" -Directory -ErrorAction Ignore |
                 Where-Object { $_.Name -match "^($names)$" } | ForEach-Object FullName)
# "<vendor>\<jdk>\include" -> the JDK is the folder holding include.
$roots = @("$env:ProgramFiles", "${env:ProgramFiles(x86)}") | Where-Object { $_ }
$candidates += @($roots | ForEach-Object { Get-ChildItem "$_\*\*\include" -ErrorAction Ignore } |
                 ForEach-Object { Split-Path $_.FullName })
$jdk = $null
foreach ($c in $candidates) {
  if ($c -and (Jdk-Machine $c) -eq $want) { $jdk = $c; break }
}
if (-not $jdk) {
  throw "no $Platform JDK found (JAVA_HOME=$env:JAVA_HOME, JAVA_HOME_*_$suffix, tool cache, Program Files)"
}
Write-Host "jdk: $jdk"
# Quote the -D args: PowerShell does not expand $Kind in a bare token that starts with '-'.
if ($Ninja) {
  # The compiler, linker and Ninja of the target arch, from this machine (x64): what -A gives the
  # Visual Studio generator. Into this process only — each build-win.ps1 runs in its own.
  $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
  $vcarch = @{ 'x64' = 'x64'; 'Win32' = 'x64_x86'; 'ARM64' = 'x64_arm64' }[$Platform]
  $vars = cmd /c "`"$vs\VC\Auxiliary\Build\vcvarsall.bat`" $vcarch >nul 2>&1 && set"
  if ($LASTEXITCODE) { throw "vcvarsall $vcarch failed" }
  foreach ($line in $vars) {
    if ($line -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
  }
  $cache = @()
  if ($Launcher) { $cache = @("-DCMAKE_C_COMPILER_LAUNCHER=$Launcher", "-DCMAKE_CXX_COMPILER_LAUNCHER=$Launcher") }
  cmake -S . -B $b -G Ninja -DCMAKE_BUILD_TYPE=Release -DMEBET_MSVC_Z7=ON "-DMEBET_BUILD_KIND=$Kind" "-DMEBET_JAVA_HOME=$jdk" @cache
  if ($LASTEXITCODE) { throw "configure failed" }
  cmake --build $b --parallel
  if ($LASTEXITCODE) { throw "build failed" }
  $bin = "$b/src/windows"
} else {
  cmake -S . -B $b -G "Visual Studio 17 2022" -A $Platform "-DMEBET_BUILD_KIND=$Kind" "-DMEBET_JAVA_HOME=$jdk"
  if ($LASTEXITCODE) { throw "configure failed" }
  cmake --build $b --config Release --parallel
  if ($LASTEXITCODE) { throw "build failed" }
  $bin = "$b/src/windows/Release"
}

$root = if ($Dist) { $Dist } else { "dist/$Kind" }
$out = "$root/$Dir"
New-Item -ItemType Directory -Force $out, "$root/symbols" | Out-Null
Copy-Item "$bin/MebetGuard.exe", "$bin/MebetGuard.dll" $out
Copy-Item "$bin/*.pdb" "$root/symbols"
# The version beside the platform folder, not in it (a file next to the exe is closed as foreign, 207): in the
# launcher it is guard/version.txt — LauncherGuard_lmodule unpacks each version into a folder of its own.
Copy-Item "$b/version.txt" "$root/version.txt"

$arch = @{ 'x64' = 'x64'; 'Win32' = 'x86'; 'ARM64' = 'arm64' }[$Platform]
$variant = @{ 'release' = 'prod'; 'devtest' = 'dev' }[$Kind]
Write-Host "built windows $arch ${variant}:"
Get-FileHash "$out/*" -Algorithm SHA256 | Format-Table -AutoSize | Out-String -Width 200

# Collapsible entry on the run summary: what was built and its hashes. ASCII source only (the
# check mark is emitted at runtime) so the script parses the same under pwsh 7 and PS 5.1.
if ($env:GITHUB_STEP_SUMMARY) {
    $check = [char]0x2705
    $rows = Get-ChildItem $out -File | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 16)
        '| `' + $_.Name + '` | ' + [math]::Round($_.Length / 1KB) + ' KB | `' + $h + '...` |'
    }
    $head = "<details><summary>$check <b>windows $arch $variant</b> - MSVC, VS2022 -A $Platform, kind=$Kind</summary>"
    $md = @($head, "", "| file | size | sha256 |", "|---|---|---|") + $rows + @("</details>", "")
    ($md -join "`n") | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding utf8
}
