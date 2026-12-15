@echo off
rem Installs nir into .venv in this folder (no admin rights) and finds TShark. Safe to re-run.
rem Add  -RunTests  to also run the test suite:  INSTALL.bat -RunTests
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\install.ps1" %*
set RC=%ERRORLEVEL%
if not defined NIR_NO_PAUSE pause
exit /b %RC%
