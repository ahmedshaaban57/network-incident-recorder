@echo off
rem Opens a separate, empty browser window that also saves its encryption keys to captures\keys.txt.
rem Record with Wireshark at the same time, then add both files to Stallmark together.
rem Optional: RECORD_WITH_KEYS.bat firefox   (or brave, chrome, edge)
setlocal
cd /d "%~dp0"
if not exist captures mkdir captures
set "SSLKEYLOGFILE=%~dp0captures\keys.txt"
set "FRESH=%TEMP%\stallmark-browser"
set "WANT=%~1"
set "FOUND="
call :try brave   "%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe"
call :try brave   "%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"
call :try chrome  "%ProgramFiles%\Google\Chrome\Application\chrome.exe"
call :try chrome  "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
call :try edge    "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
call :try firefox "%ProgramFiles%\Mozilla Firefox\firefox.exe"
if not defined FOUND goto none
if not exist "%FRESH%-%NAME%" mkdir "%FRESH%-%NAME%"
echo.
echo  Opening %NAME% with an empty profile.
echo.
echo  1. Start recording in Wireshark first, if you have not yet.
echo  2. In the new window, open the slow page.
echo  3. Stop Wireshark and save the recording.
echo  4. Close the new window.
echo  5. In Stallmark, choose the recording AND this file together:
echo       %SSLKEYLOGFILE%
echo.
echo  KEEP BOTH FILES PRIVATE. With them, anyone can read what you did in that window,
echo  passwords included. Do not sign in to anything important there, and delete
echo  both files when you are done.
echo.
if "%NAME%"=="firefox" (start "" "%FOUND%" -no-remote -profile "%FRESH%-%NAME%") else (start "" "%FOUND%" --no-first-run --user-data-dir="%FRESH%-%NAME%")
pause
exit /b 0

:try
if defined FOUND exit /b 0
if not "%WANT%"=="" if /i not "%WANT%"=="%~1" exit /b 0
if exist "%~2" set "FOUND=%~2" & set "NAME=%~1"
exit /b 0

:none
echo  No %WANT% browser was found. Install Brave, Chrome, Edge or Firefox, or name one of them:
echo    RECORD_WITH_KEYS.bat firefox
pause
exit /b 1
