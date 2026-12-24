param(
    [ValidateSet("Debug", "Release", "Release_Verbose", "Release_VMProtect")]
    [string]$Configuration = "Release",
    [string]$Platform = "x64"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$OutBin = Join-Path $RepoRoot "out\bin\$Platform"
$GenDir = Join-Path $RepoRoot "out\generated"
New-Item -ItemType Directory -Force -Path $GenDir | Out-Null

# Pack.vcxproj defines only Debug and Release; prefer matching, fall back to Release.
$packCfg = if ($Configuration -eq "Debug") { "Debug" } else { "Release" }
$packExe = Join-Path $OutBin "$packCfg\Pack.exe"
if (-not (Test-Path $packExe)) {
    $packExe = Join-Path $OutBin "Release\Pack.exe"
}
if (-not (Test-Path $packExe)) {
    throw "Pack.exe not found under $OutBin"
}

$isVerbose = $Configuration -in @("Debug", "Release_Verbose")
$driverCfg = if ($Configuration -eq "Debug") { "Release_Verbose" } else { $Configuration }
$driverName = if ($isVerbose) { "zDriver_verbose.sys" } else { "zDriver.sys" }
$driverPath = Join-Path $OutBin "$driverCfg\$driverName"
if (-not (Test-Path $driverPath)) {
    throw "Driver binary not found: $driverPath"
}

$outHeader = if ($isVerbose) {
    Join-Path $GenDir "zDriver_verbose_res.h"
} else {
    Join-Path $GenDir "zDriver_res.h"
}

& $packExe $driverPath $outHeader "ZDRIVER"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Packed $driverPath -> $outHeader"
