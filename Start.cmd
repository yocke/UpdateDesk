@echo off
setlocal
set "PYW=C:\Python314\pythonw.exe"
if not exist "%PYW%" (
    echo UpdateDesk needs Python 3.14 at "%PYW%".
    echo Install Python 3.14 x64 or edit the PYW path in this file.
    pause
    exit /b 1
)
start "" /D "%~dp0." "%PYW%" -I "%~dp0UpdateDesk.pyw"
