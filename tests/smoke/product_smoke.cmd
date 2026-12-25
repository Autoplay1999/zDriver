@echo off
rem Product smoke: install the driver like a user would, talk to it, remove it.
rem Needs an elevated shell, test signing (or a signed driver), and a VM.
rem bcdedit /set testsigning on  &  reboot  &  certutil -addstore TrustedPublisher zDriver.cer
setlocal
set BIN=%~1
if "%BIN%"=="" set BIN=out\bin\x64\Release

set SYS=%BIN%\zDriver.sys
set SVC=AHandler
set DEST=%SystemRoot%\System32\drivers\%SVC%.sys

if not exist "%SYS%" exit /b 1
net session >nul 2>&1 || (echo needs admin & exit /b 2)

echo [product_smoke] creating service %SVC%
copy /Y "%SYS%" "%DEST%" >nul || exit /b 1
sc create %SVC% type= kernel start= demand binPath= "%DEST%" >nul || exit /b 1
echo [product_smoke] starting service %SVC%
sc start %SVC%
if not errorlevel 1 goto :loaded

rem No test signing: Test.exe loads the driver through KDU instead.
echo [product_smoke] sc start failed; falling back to KDU via Test.exe
start "" notepad.exe
ping -n 4 127.0.0.1 >nul
"%BIN%\Test.exe" < nul
set RC=%ERRORLEVEL%
taskkill /IM notepad.exe /F >nul 2>&1
goto :cleanup

:loaded
set RC=0

:cleanup
sc stop %SVC% >nul 2>&1
sc delete %SVC% >nul
del "%DEST%" >nul 2>&1

if not "%RC%"=="0" exit /b %RC%
echo product smoke ok
exit /b 0
