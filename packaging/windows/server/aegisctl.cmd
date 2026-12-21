@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0aegisctl.ps1" %*
exit /b %ERRORLEVEL%
