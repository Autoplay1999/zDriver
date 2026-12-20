@echo off
rem Product smoke: install the driver like a user would, talk to it, remove it.
rem Needs an elevated shell, test signing (or a signed driver), and a VM.
rem bcdedit /set testsigning on  &  reboot  &  certutil -addstore TrustedPublisher zDriver.cer
setlocal
set BIN=%~1
if "%BIN%"=="" set BIN=bin

set SYS=%BIN%\zDriver.sys
set SVC=AHandler
set DEST=%SystemRoot%\System32\drivers\%SVC%.sys

if not exist "%SYS%" exit /b 1
net session >nul 2>&1 || (echo needs admin & exit /b 2)

copy /Y "%SYS%" "%DEST%" >nul || exit /b 1
sc create %SVC% type= kernel start= demand binPath= "%DEST%" >nul || exit /b 1
sc start %SVC%
set RC=%ERRORLEVEL%
sc stop %SVC% >nul 2>&1
sc delete %SVC% >nul
del "%DEST%" >nul 2>&1

if not "%RC%"=="0" exit /b %RC%
echo product smoke ok
exit /b 0
