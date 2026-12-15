@echo off
rem Runs the nir command from this folder's .venv (run INSTALL.bat once first).
rem Examples:
rem   NIR.bat --db incidents.db add C:\captures\slow.pcapng --branch cairo-office --service web
rem   NIR.bat --db incidents.db timeline --branch cairo-office --service web
set PYTHONUTF8=1
if not exist "%~dp0.venv\Scripts\nir.exe" (
  echo nir is not installed yet. Double-click INSTALL.bat first.
  exit /b 1
)
"%~dp0.venv\Scripts\nir.exe" %*
