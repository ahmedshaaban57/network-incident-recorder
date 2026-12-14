@echo off
rem Syncs first (safe, fast-forward only), then starts the nir web viewer locally.
rem   START_PROJECT.bat            your own evidence in incidents.db (empty at first: use "Add evidence")
rem   START_PROJECT.bat demo.db    the synthetic example incident
rem Only runs when YOU double-click it; the background sync task never runs project code.
cd /d "%~dp0"
rem UTF-8 mode avoids UnicodeEncodeError on Arabic/non-ASCII text (audit finding).
set PYTHONUTF8=1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\nir-sync.ps1"
echo.
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
if exist "%~dp0.venv\Scripts\python.exe" set PY="%~dp0.venv\Scripts\python.exe"
%PY% -m nir --help >nul 2>nul || (echo Python 3.10+ is required: https://www.python.org/downloads/  then run INSTALL.bat & pause & exit /b 1)
set "DB=incidents.db"
if not "%~1"=="" set "DB=%~1"
if /i "%DB%"=="demo.db" if not exist demo.db (
  echo Creating demo.db from the synthetic incident fixture...
  %PY% -m nir --db demo.db add fixtures\incident-2026-12-10 --branch branch-north --service payments-api
)
echo Starting the viewer on %DB% at http://127.0.0.1:8765/  (Ctrl+C to stop)
echo Use the "Add evidence" box on the page to upload pcap, HAR, OTLP JSON and other files.
start "" http://127.0.0.1:8765/
%PY% -m nir --db "%DB%" serve --host 127.0.0.1 --port 8765
pause
