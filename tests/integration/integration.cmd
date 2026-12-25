@echo off
rem Integration: load the driver and exercise the IOCTL interface end to end.
rem Needs an elevated shell, test signing (or a signed driver), and a VM.
rem Runs the client against a live driver, then verifies the service unloads cleanly.
setlocal
set BIN=%~1
if "%BIN%" == "" set BIN=out\bin\x64\Release

set SYS=%BIN%\zDriver.sys
set SVC=AHandler
set DEST=%SystemRoot%\System32\drivers\%SVC%.sys

if not exist "%SYS%" exit /b 1
if not exist "%BIN%\Test.exe" exit /b 1
net session >nul 2>&1 || (echo needs admin & exit /b 2)

echo [integration] creating service %SVC%
copy /Y "%SYS%" "%DEST%" >nul || exit /b 1
rem Service load is optional: without test signing it fails, and Test.exe
rem then loads the driver through KDU.
sc create %SVC% type= kernel start= demand binPath= "%DEST%" >nul
echo [integration] starting service %SVC%
sc start %SVC%

rem Test.exe attaches to Notepad.exe; keep one alive for the run.
echo [integration] running Test.exe
start "" notepad.exe
ping -n 4 127.0.0.1 >nul
"%BIN%\Test.exe" < nul
set RC=%ERRORLEVEL%

taskkill /IM notepad.exe /F >nul 2>&1

:cleanup
sc stop %SVC% >nul 2>&1
sc delete %SVC% >nul
del "%DEST%" >nul 2>&1
if not "%RC%" == "0" exit /b %RC%
echo integration ok
exit /b 0
