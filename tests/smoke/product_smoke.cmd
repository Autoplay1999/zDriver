@echo off
rem Product smoke: launch target process and exercise Test.exe (loads driver via KDU).
rem Needs an elevated shell.
setlocal
set BIN=%~1
if "%BIN%"=="" set BIN=out\bin\x64\Release

if not exist "%BIN%\zDriver.sys" exit /b 1
if not exist "%BIN%\Test.exe" exit /b 1
net session >nul 2>&1 || (echo needs admin & exit /b 2)

echo [product_smoke] running Test.exe
start "" notepad.exe
ping -n 4 127.0.0.1 >nul
"%BIN%\Test.exe" < nul
set RC=%ERRORLEVEL%
taskkill /IM notepad.exe /F >nul 2>&1

if not "%RC%"=="0" exit /b %RC%
echo product smoke ok
exit /b 0
