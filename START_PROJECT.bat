@echo off
rem Syncs first (safe, fast-forward only), then starts the nir web viewer locally.
rem Only runs when YOU double-click it; the background sync task never runs project code.
rem NOT TESTED ON WINDOWS.
cd /d "%~dp0"
rem UTF-8 mode avoids UnicodeEncodeError on Arabic/non-ASCII text (audit finding).
set PYTHONUTF8=1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\nir-sync.ps1"
echo.
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% -m nir --help >nul 2>nul || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)
if not exist demo.db (
  echo Creating demo.db from the synthetic incident fixture...
  %PY% -m nir --db demo.db import fixtures\incident-2026-12-10\claims.jsonl fixtures\incident-2026-12-10\client_trace.jsonl fixtures\incident-2026-12-10\proxy.jsonl fixtures\incident-2026-12-10\resolver.jsonl
)
echo Starting the viewer at http://127.0.0.1:8765/  (Ctrl+C to stop)
start "" http://127.0.0.1:8765/
%PY% -m nir --db demo.db serve --host 127.0.0.1 --port 8765
pause
