@echo off
rem Smoke: the staged artifact layout is intact and built binaries behave on bad input.
setlocal
set ROOT=%~1
if "%ROOT%"=="" set ROOT=out\artifact
set BIN=%ROOT%\bin

if not exist "%BIN%\Pack.exe" exit /b 1
if not exist "%BIN%\Test.exe" exit /b 1
if not exist "%BIN%\zDriver.sys" exit /b 1
if not exist "%ROOT%\lib\zdrvctl_x64.lib" exit /b 1
if not exist "%ROOT%\lib\Hamakaze.lib" exit /b 1
if not exist "%ROOT%\lib\Tanikaze.lib" exit /b 1
if not exist "%ROOT%\lib\Taigei.lib" exit /b 1
if not exist "%ROOT%\include\zdrv\zdrv_ctl.hpp" exit /b 1
if not exist "%ROOT%\include\zdrv\zDriver_res.h" exit /b 1
if not exist "%ROOT%\include\kdu\hamakaze.h" exit /b 1
if not exist "%ROOT%\include\kdu\Shared\kdulog.h" exit /b 1
if exist "%BIN%\zDriver_res.h" exit /b 1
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
