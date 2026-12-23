@echo off
rem Double-click once: puts a Stallmark icon on your desktop. Later, double-click that icon to start.
rem To take it away: delete the icon, or run  DESKTOP_ICON.bat -Remove
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\desktop-icon.ps1" %*
set RC=%ERRORLEVEL%
if not defined NIR_NO_PAUSE pause
exit /b %RC%
