@echo off
rem ===========================================================================
rem  START_NIR.bat - double-click to open Stallmark (the network incident recorder).
rem  The first time it installs NIR into .venv in this folder (no admin rights).
rem  Then it opens the page in your browser: drop a capture or log file there.
rem    START_NIR.bat          your own evidence (incidents.db in this folder)
rem    START_NIR.bat demo     a small synthetic example incident (demo.db)
rem  In a copy that already syncs with GitHub (SYNC_NOW.bat was used), it first takes the newest version.
rem  Close this window (or press Ctrl+C) to stop NIR.
rem ===========================================================================
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
title Stallmark

rem --- 0. Newest version first, only in a copy that uses the sync ------------
rem The sync may replace this very file, so the block below is read as a whole and then starts the new copy.
if not exist "%~dp0.nir-sync\" goto :synced
if defined NIR_SYNCED goto :synced
set "NIR_SYNCED=1"
(
  echo Checking GitHub for a newer version ...
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\nir-sync.ps1"
  echo.
  "%~f0" %*
  exit /b
)
:synced

rem --- 1. First run: install (finds Python, creates .venv, installs nir) ----
if not exist "%~dp0.venv\Scripts\nir.exe" (
  echo First start: installing Stallmark into this folder. This takes about a minute and needs internet once.
  echo.
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\install.ps1"
  if errorlevel 1 goto :install_failed
  if not exist "%~dp0.venv\Scripts\nir.exe" goto :install_failed
  echo.
)

rem --- 2. TShark (Wireshark) is only needed for pcap / pcapng files ---------
if defined NIR_TSHARK if exist "%NIR_TSHARK%" goto :tshark_ok
set "NIR_TSHARK="
where tshark >nul 2>nul && goto :tshark_ok
if exist "%ProgramFiles%\Wireshark\tshark.exe" (
  set "NIR_TSHARK=%ProgramFiles%\Wireshark\tshark.exe"
  goto :tshark_ok
)
echo NOTE: TShark (part of Wireshark) was not found.
echo       Packet captures (.pcap / .pcapng) need it: https://www.wireshark.org/download.html
echo       HAR, curl, Sysmon, k6, blackbox, Zeek and OpenTelemetry files work without it.
echo.
:tshark_ok

rem --- 3. Start the page ------------------------------------------------------
set "DB=%~dp0incidents.db"
if /i "%~1"=="demo" (
  set "DB=%~dp0demo.db"
  if not exist "%~dp0demo.db" (
    echo Creating demo.db from the synthetic example incident ...
    "%~dp0.venv\Scripts\nir.exe" --db "%~dp0demo.db" add "%~dp0fixtures\incident-2026-12-10" --branch branch-north --service payments-api
  )
)
set "MODE=dashboard"
if defined NIR_NO_BROWSER set "MODE=serve"
echo Starting Stallmark. Your browser opens on http://127.0.0.1:8765/ (or the next free port shown below).
echo Drop a file on the page, type the branch and service, and press "Find where the delay started".
echo Keep this window open while you use Stallmark. Close it to stop.
echo.
"%~dp0.venv\Scripts\nir.exe" --db "%DB%" %MODE% --host 127.0.0.1 --port 8765
if errorlevel 1 if not defined NIR_NO_PAUSE pause
exit /b 0

:install_failed
echo.
echo Stallmark could not be installed. The message above says why. The usual fixes:
echo   - Python missing: install Python 3.10 or newer from https://www.python.org/downloads/
echo     If its installer shows the box "Add python.exe to PATH", tick it. Then double-click START_NIR.bat again.
echo   - No internet: the first start downloads setuptools once; connect and try again.
if not defined NIR_NO_PAUSE pause
exit /b 1
