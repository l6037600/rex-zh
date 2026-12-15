@echo off
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0rex-zh.ps1" -Uninstall %*
echo.
pause
