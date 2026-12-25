param(
    [ValidateSet("Debug", "Release")]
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

$driverPath = Join-Path $OutBin "Release\zDriver.sys"
if (-not (Test-Path $driverPath)) {
    throw "Driver binary not found: $driverPath"
}

$outHeader = Join-Path $GenDir "zDriver_res.h"

& $packExe $driverPath $outHeader "ZDRIVER"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Packed $driverPath -> $outHeader"
