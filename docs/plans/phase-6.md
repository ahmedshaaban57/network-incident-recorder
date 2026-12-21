# Phase 6 plan: one-click start on Windows

Goal: anyone double-clicks `START_NIR.bat` and the GUI opens in the browser. No new dependency.

1. `START_NIR.bat` (project root), plain cmd, works from any folder (`cd /d "%~dp0"`), UTF-8 mode.
2. First run: if `.venv\Scripts\nir.exe` is missing, run the existing installer
   (`scripts\windows\install.ps1`, the same one INSTALL.bat uses). It already finds Python 3.10+
   (`py -3` or `python`) and prints a clear message with the download link when Python is missing,
   creates `.venv`, installs nir and saves `NIR_TSHARK`. If it fails: say so in plain words, pause, exit 1.
3. TShark: use `NIR_TSHARK`, then `tshark` on PATH, then `%ProgramFiles%\Wireshark\tshark.exe`
   (set `NIR_TSHARK` for this window, because `setx` only reaches new windows). If none: a clear
   yellow-style message "pcap/pcapng files need Wireshark (link); HAR, curl, Sysmon ... still work",
   and carry on (not fatal).
4. Start `nir dashboard` on `incidents.db` in the project folder (same database as NIR.bat), which
   opens the browser and moves to the next free port if 8765 is busy. `START_NIR.bat demo` loads the
   synthetic example into `demo.db` first and opens that.
5. For CI and testing: `NIR_NO_BROWSER=1` runs `nir serve` (no browser); `NIR_NO_PAUSE=1` skips pauses.
6. CI (windows job): start START_NIR.bat in the background with NIR_NO_BROWSER=1, wait for
   http://127.0.0.1:8765/ to answer, check the page has the drop zone, then stop it.
7. Docs: README quick start (phase 7) and both beginner guides mention START_NIR.bat.
8. Laptop test (only Ahmed can do it): double-click START_NIR.bat on the laptop, once with
   Python/TShark present. Goes on the morning list.
