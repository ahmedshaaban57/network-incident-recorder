@echo off
rem Runs the nir command from this folder's .venv (run INSTALL.bat once first).
rem Examples:
rem   NIR.bat add C:\captures\slow.pcapng --branch cairo-office --service web
rem   NIR.bat timeline --branch cairo-office --service web
rem   NIR.bat dashboard        (opens the web dashboard in your browser)
rem Without --db, everything goes to incidents.db in THIS folder, whatever folder you run it from,
rem so NIR.bat add ... and START_PROJECT.bat / NIR.bat dashboard always see the same data.
set PYTHONUTF8=1
if not defined NIR_DB set "NIR_DB=%~dp0incidents.db"
if not exist "%~dp0.venv\Scripts\nir.exe" (
  echo nir is not installed yet. Double-click INSTALL.bat first.
  exit /b 1
)
"%~dp0.venv\Scripts\nir.exe" %*
