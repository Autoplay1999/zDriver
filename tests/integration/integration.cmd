@echo off
rem Integration: run Test.exe (loads driver via KDU) and exercise the IOCTL interface end to end.
rem Needs an elevated shell.
setlocal
set BIN=%~1
if "%BIN%" == "" set BIN=out\bin\x64\Release

if not exist "%BIN%\zDriver.sys" exit /b 1
if not exist "%BIN%\Test.exe" exit /b 1
net session >nul 2>&1 || (echo needs admin & exit /b 2)

rem Test.exe attaches to Notepad.exe; keep one alive for the run.
echo [integration] running Test.exe
start "" notepad.exe
ping -n 4 127.0.0.1 >nul
"%BIN%\Test.exe" < nul
set RC=%ERRORLEVEL%

taskkill /IM notepad.exe /F >nul 2>&1

if not "%RC%" == "0" exit /b %RC%
echo integration ok
exit /b 0
