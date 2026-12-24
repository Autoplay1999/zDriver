param(
    [string]$Configuration = "Release",
    [string]$Platform = "x64"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DepsDir = Join-Path $RepoRoot "out\deps"
$ObjDir = Join-Path $RepoRoot "out\obj\deps"
New-Item -ItemType Directory -Force -Path $DepsDir, $ObjDir | Out-Null

function Resolve-Tool([string]$Name, [string[]]$SubPaths) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -property installationPath
        foreach ($sub in $SubPaths) {
            $candidate = Join-Path $vsPath $sub
            if (Test-Path $candidate) { return $candidate }
        }
    }
    throw "Required tool '$Name' not found in PATH or Visual Studio installation."
}

$cmake = Resolve-Tool "cmake" @(
    "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
)
$msbuild = Resolve-Tool "msbuild" @(
    "MSBuild\Current\Bin\amd64\MSBuild.exe",
    "MSBuild\Current\Bin\MSBuild.exe"
)

# 1. Build static zlib into out/obj/deps/zlib
$zlibSrc = Join-Path $RepoRoot "external\zlib"
$zlibBuild = Join-Path $ObjDir "zlib"
& $cmake -S $zlibSrc -B $zlibBuild -A $Platform -DZLIB_BUILD_SHARED=OFF -DZLIB_BUILD_STATIC=ON -DZLIB_BUILD_TESTING=OFF
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build $zlibBuild --config $Configuration
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$zlibLib = Get-ChildItem -Path (Join-Path $zlibBuild $Configuration) -Filter "*.lib" |
    Where-Object { $_.Name -in @("libzs.lib", "zlibstatic.lib", "zs.lib") } |
    Select-Object -First 1
if (-not $zlibLib) {
    throw "Static zlib library not found in $(Join-Path $zlibBuild $Configuration)"
}
Copy-Item -Force $zlibLib.FullName (Join-Path $DepsDir "zlib.lib")

# 2. Build KNSoft.Syscall against the local KNSoft.NDK submodule
$syscallProj = Join-Path $RepoRoot "external\KNSoft.Syscall\Source\KNSoft.Syscall\KNSoft.Syscall.vcxproj"
$ndkTargets = "..\..\..\KNSoft.NDK\Source\KNSoft.NDK.targets"
$origContent = Get-Content $syscallProj -Raw
try {
    $patched = $origContent -replace [regex]::Escape('..\packages\KNSoft.NDK.1.2.51-beta\build\KNSoft.NDK.targets'), $ndkTargets
    if ($patched -ne $origContent) {
        Set-Content -Path $syscallProj -Value $patched -NoNewline
    }
    & $msbuild $syscallProj /m /p:Configuration=$Configuration /p:Platform=$Platform /p:IntDir="$ObjDir\KNSoft.Syscall\$Platform\$Configuration\" /p:OutDir="$ObjDir\KNSoft.Syscall\bin\$Platform\$Configuration\"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    if ((Get-Content $syscallProj -Raw) -ne $origContent) {
        Set-Content -Path $syscallProj -Value $origContent -NoNewline
    }
}

$syscallLib = Get-ChildItem -Recurse -Path (Join-Path $ObjDir "KNSoft.Syscall") -Filter "KNSoft.Syscall.lib" | Select-Object -First 1
if (-not $syscallLib) {
    $syscallLib = Get-ChildItem -Recurse -Path (Join-Path $RepoRoot "external\KNSoft.Syscall\Source") -Filter "KNSoft.Syscall.lib" | Select-Object -First 1
}
if (-not $syscallLib) {
    throw "KNSoft.Syscall.lib not found after build."
}
Copy-Item -Force $syscallLib.FullName (Join-Path $DepsDir "KNSoft.Syscall.lib")

Write-Host "Built deps -> $DepsDir"
