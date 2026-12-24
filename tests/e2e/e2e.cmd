@echo off
rem E2E: full user journey on a configured VM.
rem 1) driver pack: Pack.exe on zDriver.sys -> zDriver_res.h regenerated
rem 2) product smoke: install / start / stop / remove
rem 3) integration: client talks to the live driver
setlocal
set BIN=%~1
if "%BIN%"=="" set BIN=out\bin\x64\Release

call "%~dp0..\smoke\product_smoke.cmd" "%BIN%" || exit /b 1
call "%~dp0..\integration\integration.cmd" "%BIN%" || exit /b 1

echo e2e ok
exit /b 0
