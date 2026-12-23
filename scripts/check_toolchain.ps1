<#
.SYNOPSIS
  VIV Browser — Phase 0 Windows Toolchain & Hardware Verifier.
  Classifies the host honestly as LOCAL_DEV_ONLY or FULL_CHROMIUM_BUILDER.
#>
param(
  [switch]$RequireFullBuilder
)

$ErrorActionPreference = "Stop"

Write-Host "=== VIV Browser Toolchain & Host Verification (Phase 0) ===" -ForegroundColor Cyan

# OS Check
$osVer = [System.Environment]::OSVersion.Version
$is64 = [System.Environment]::Is64BitOperatingSystem
$build = $osVer.Build
$osTier = "UNSUPPORTED"
if ($is64 -and $build -ge 22000) {
  $osTier = "PRIMARY (Windows 11 x64)"
} elseif ($is64 -and $build -ge 19045) {
  $osTier = "COMPATIBILITY (Windows 10 22H2 x64 — EOS/ESU limits apply)"
}
Write-Host ("OS Build       : {0} | 64-bit: {1} | Tier: {2}" -f $osVer, $is64, $osTier)

# CPU & Disk (avoid CIM so script works cleanly in restricted environments too)
$logicalCpus = [System.Environment]::ProcessorCount
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$driveLetter = $repoRoot.Substring(0, 2) + "\"
$drive = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.Name -eq $driveLetter }
$freeGb = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
$totalGb = [math]::Round($drive.TotalSize / 1GB, 1)
Write-Host ("CPU Threads    : {0}" -f $logicalCpus)
Write-Host ("Drive {0}      : {1} GB free / {2} GB total ({3})" -f $driveLetter, $freeGb, $totalGb, $drive.DriveFormat)

# OneDrive safety check
$inOneDrive = $repoRoot -match "OneDrive"
if ($inOneDrive) {
  Write-Host "[WARN] Workspace is inside OneDrive ($repoRoot)." -ForegroundColor Yellow
  Write-Host "       Keep Chromium checkout (C:\src\viv-engine) and CARGO_TARGET_DIR/out outside OneDrive." -ForegroundColor Yellow
}

# RAM (best-effort via CIM; graceful fallback if restricted)
$ramGb = $null
try {
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
  $ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
  Write-Host ("RAM            : {0} GB" -f $ramGb)
} catch {
  Write-Host "RAM            : [Restricted by environment — verify manually >= 32 GB for full Chromium link]" -ForegroundColor Yellow
}

# Required tool probes
Write-Host ""
Write-Host "--- Toolchain Status ---" -ForegroundColor Cyan
$tools = @(
  @{ Name = "git";      Role = "core" },
  @{ Name = "python";   Role = "core" },
  @{ Name = "node";     Role = "webui" },
  @{ Name = "npm";      Role = "webui" },
  @{ Name = "pnpm";     Role = "webui-opt" },
  @{ Name = "rustc";    Role = "rust" },
  @{ Name = "cargo";    Role = "rust" },
  @{ Name = "cl";       Role = "chromium" },
  @{ Name = "clang-cl"; Role = "chromium" },
  @{ Name = "gn";       Role = "chromium" },
  @{ Name = "ninja";    Role = "chromium" },
  @{ Name = "gclient";  Role = "chromium" }
)

$missingRust = @()
$missingChromium = @()
foreach ($t in $tools) {
  $cmd = Get-Command $t.Name -ErrorAction SilentlyContinue
  if ($cmd) {
    Write-Host ("[OK]      {0,-10} ({1,-9}) -> {2}" -f $t.Name, $t.Role, $cmd.Source) -ForegroundColor Green
  } else {
    Write-Host ("[MISSING] {0,-10} ({1,-9})" -f $t.Name, $t.Role) -ForegroundColor Yellow
    if ($t.Role -eq "rust") { $missingRust += $t.Name }
    if ($t.Role -eq "chromium") { $missingChromium += $t.Name }
  }
}

# SDK / VS path checks
$sdkPaths = @(
  "C:\Program Files\Microsoft Visual Studio",
  "C:\Program Files (x86)\Microsoft Visual Studio",
  "C:\Program Files (x86)\Windows Kits\10",
  "C:\src\depot_tools",
  "C:\depot_tools"
)
Write-Host ""
Write-Host "--- Visual Studio / Windows SDK / depot_tools ---" -ForegroundColor Cyan
foreach ($p in $sdkPaths) {
  $exists = Test-Path $p
  $label = if ($exists) { "[FOUND]   " } else { "[NOTFOUND]" }
  $color = if ($exists) { "Green" } else { "DarkGray" }
  Write-Host ("{0} {1}" -f $label, $p) -ForegroundColor $color
}

# Honest classification
$diskOkForChromium = ($drive.DriveFormat -eq "NTFS") -and ($freeGb -ge 150)
$ramOkForChromium = ($null -eq $ramGb) -or ($ramGb -ge 32)
$isFullBuilder = $diskOkForChromium -and $ramOkForChromium -and ($missingChromium.Count -eq 0) -and (-not $inOneDrive)

Write-Host ""
if ($isFullBuilder) {
  Write-Host "RESULT: FULL_CHROMIUM_BUILDER READY" -ForegroundColor Green
  exit 0
} else {
  Write-Host "RESULT: LOCAL_DEV_ONLY (Cannot run full Chromium build on this host)" -ForegroundColor Yellow
  if (-not $diskOkForChromium) {
    Write-Host ("  - Disk free {0} GB < 150 GB NTFS minimum for Chromium checkout/build." -f $freeGb)
  }
  if ($missingChromium.Count -gt 0) {
    Write-Host ("  - Missing Chromium builder tools: {0}" -f ($missingChromium -join ", "))
  }
  if ($missingRust.Count -gt 0) {
    Write-Host ("  - Missing local Rust tools (install via rustup before Phase 1): {0}" -f ($missingRust -join ", "))
  }
  if ($RequireFullBuilder) {
    exit 1
  }
  exit 0
}
