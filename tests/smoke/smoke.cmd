@echo off
rem Smoke: the built binaries start and behave on bad input.
setlocal
set BIN=%~1
if "%BIN%"=="" set BIN=out\bin\x64\Release

if not exist "%BIN%\Pack.exe" exit /b 1
if not exist "%BIN%\Test.exe" exit /b 1
if not exist "%BIN%\zDriver.sys" exit /b 1
if not exist "%BIN%\zdrvctl_x64.lib" exit /b 1
if not exist "%BIN%\include\zdrv\zdrv_ctl.hpp" exit /b 1
if exist "%BIN%\zDriver" exit /b 1

rem Pack with no args prints usage and exits 1.
"%BIN%\Pack.exe" >nul 2>&1
if not errorlevel 1 exit /b 1

rem Pack round-trips a file into a _res.h.
echo hello smoke > "%TEMP%\smoke_input.bin"
"%BIN%\Pack.exe" "%TEMP%\smoke_input.bin"
if errorlevel 1 exit /b 1
if not exist "%TEMP%\smoke_input_res.h" exit /b 1
del "%TEMP%\smoke_input.bin" "%TEMP%\smoke_input_res.h"

echo smoke ok
exit /b 0
