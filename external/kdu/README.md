# KDU (Prebuilt Static Libraries)

Prebuilt x64 static libraries of a custom static-library build of KDU (exposing `extern int KDUMain(LPTSTR CommandLine)`), linked by `tests/harness/Test.vcxproj` to map `zDriver.sys` when test signing is not enabled.

## Binaries (`lib/x64/`)

- Release / `Release_VMProtect`: `drv64.lib`, `kdu.lib`, `Taigei64.lib`
- Debug / `Release_Verbose`: `drv64_verbose.lib`, `kdu_verbose.lib`, `Taigei64_verbose.lib`

## Maintenance Notes

- Built for `x64` Windows static CRT (`/MT`); `LNK4099` warnings on verbose builds are expected because the matching `.pdb` files are not distributed alongside the `.lib`s.
- If a source repository for this static-lib fork is available, prefer replacing these prebuilt binaries with a git submodule built from source in `scripts/build_deps.ps1`.
