# zDriver

Windows x64 kernel-mode memory/process driver, user-mode static client library (`zdrvctl`), resource packer, and test suite.

## Directory Layout

```text
zDriver/
├── build/props/Common.props   # Shared MSBuild paths (OutDir, IntDir, IncludePath, LibraryPath)
├── include/zdrv/              # Shared KM/UM protocol, public client API & first-party zd_* encoder/format headers
├── src/
│   ├── driver/                # Kernel-mode driver (zDriver.sys)
│   ├── client/                # User-mode static library (zdrvctl_x64*.lib)
│   └── tools/pack/            # Driver image packer CLI (Pack.exe)
├── tests/
│   ├── harness/               # Live driver test runner (Test.exe)
│   ├── unit/                  # CMake unit tests (UnitTest.exe)
│   ├── smoke/                 # Binary & product smoke scripts
│   ├── integration/           # Live IOCTL integration script (VM)
│   └── e2e/                   # End-to-end VM journey script
├── scripts/                   # Shared local/CI PowerShell build helpers
├── external/                  # Submodules (phnt, KNSoft.*, xorstr, zlib) & vendored/prebuilt deps (kdu, ldisasm, vmp)
└── out/                       # (gitignored) Unified build output: bin/, obj/, generated/, deps/
```

## Build (x64 Release)

```powershell
# 1. Build third-party static dependencies -> out/deps/
.\scripts\build_deps.ps1

# 2. Build driver and packer -> out/bin/x64/Release/
msbuild zDriver.sln /t:zDriver /m /p:Configuration=Release /p:Platform=x64 /p:SpectreMitigation=false /p:EnableInfVerif=false
msbuild zDriver.sln /t:Pack /m /p:Configuration=Release /p:Platform=x64 /p:SpectreMitigation=false

# 3. Generate embedded driver header -> out/generated/zDriver_res.h
.\scripts\pack_driver.ps1 -Configuration Release

# 4. Build Control (zdrvctl) and Test harness
msbuild zDriver.sln /t:Test /m /p:Configuration=Release /p:Platform=x64 /p:SpectreMitigation=false
```

## Tests

```powershell
# Unit tests
cmake -S tests\unit -B out\obj\unit -A x64
cmake --build out\obj\unit --config Release
.\out\obj\unit\Release\UnitTest.exe

# Smoke tests
tests\smoke\smoke.cmd out\bin\x64\Release
```

Driver load, integration, and E2E tests (`tests/smoke/product_smoke.cmd`, `tests/integration/integration.cmd`, `tests/e2e/e2e.cmd`) require an elevated shell inside a test-signing VM.
