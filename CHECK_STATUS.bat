@echo off
rem Shows sync status and git state. Changes nothing.
cd /d "%~dp0"
echo === Last sync result ===
if exist ".nir-sync\status.txt" (type ".nir-sync\status.txt") else (echo No sync has run yet.)
echo.
echo === Last successful sync ===
if exist ".nir-sync\last-success.txt" (type ".nir-sync\last-success.txt") else (echo Never.)
echo.
echo === Scheduled Task ===
schtasks /Query /TN nir-sync /FO LIST 2>nul | findstr /I "TaskName Status Next" || echo Not installed.
echo.
echo === Git ===
git status -sb
git log --oneline -5
echo.
echo === Last 15 log lines ===
if exist ".nir-sync\sync.log" powershell.exe -NoProfile -Command "Get-Content '.nir-sync\sync.log' -Tail 15"
echo.
pause
