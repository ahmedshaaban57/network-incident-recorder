@echo off
rem Manual, safe sync: fast-forward only, never overwrites local changes. See SYNC_README.md
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\nir-sync.ps1"
echo.
pause
