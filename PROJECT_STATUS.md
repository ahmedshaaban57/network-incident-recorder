# Project status

Updated: 2026-12-12 ~14:45Z (backup/handoff session).

## Code

- Version 0.2.0 + Zeek importer. Audited checkpoint: `c164f92` on `master`.
- Tests: `python3 -m unittest discover -s tests` -> **77 ran, 77 OK** with TShark 4.2.2 installed
  (re-run 2026-12-12 14:4xZ in the cloud). Without TShark, 12 of them skip.
- Fixed on `cloud-dev` 2026-12-12: UnicodeEncodeError on non-ASCII (Arabic) text (audit finding); now 79 tests.
- 2026-12-13, on Ahmed's Windows 11 laptop (Python 3.13): 88 ran, 88 OK with TShark 4.6.10 on PATH;
  88 ran, 18 skipped without it.
- Full audit: `PROJECT_AUDIT.md`; competitor table: `COMPETITOR_COMPARISON.md`; roadmap:
  `DEVELOPMENT_ROADMAP.md`; beginner guides: `BEGINNER_GUIDE_EN.md`, `BEGINNER_GUIDE_AR.md`.

## Backup

| Item | State |
|---|---|
| Cloud project folder `/mnt/project-files/network-incident-recorder/` with full git history | yes |
| Private GitHub repo `ahmedshaaban57/network-incident-recorder` | yes, since 2026-12-13: `master` and `cloud-dev` |
| Branches | `master` (checkpoints), `cloud-dev` (ongoing work) |
| Laptop clone | yes, 2026-12-13: `C:\Users\Asus\Desktop\Projects\Network Incident Recorder\network-incident-recorder` (branch `cloud-dev`, `origin` = the GitHub repo) |

## Windows sync kit

`SYNC_NOW.bat`, `CHECK_STATUS.bat`, `START_PROJECT.bat`, `scripts/windows/nir-sync.ps1`,
`install-sync-task.ps1`, `uninstall-sync-task.ps1`, `SYNC_README.md`.

**2026-12-13, Windows 11, PowerShell 5.1:** `nir-sync.ps1` failed at first (an empty `$PSScriptRoot` in a
`param()` default); fixed, then run by hand (see `PROGRESS.md` item 11). Earlier, what was tested: all three `.ps1` files parse in PowerShell 7.7.1, and
`nir-sync.ps1` was run on Linux PowerShell 7.7.1 (with `Test-NetConnection` stubbed, since it is
Windows-only) against a throwaway local remote in 8 cases: up to date, behind (fast-forwarded),
uncommitted changes (skipped, file untouched), diverged (skipped, local commit kept), wrong
remote (refused), offline (refused), second instance (lock, exited), wrong branch (skipped).
All behaved as designed. That test found and fixed one real bug (a helper named `Git` shadowed
`git` and recursed). The `.bat` files and the Scheduled Task installer were not executed.

## Environment notes

- Cloud sessions have no REA connector; REA runs project-locally (`REA_RESEARCH.md`).
- The account's limit on concurrently running sessions blocked work from 09:50Z to ~14:30Z.
- Claude cloud sessions cannot run while nobody is watching on this project when a computer is
  linked (trusted-device protection): scheduled runs need Ahmed's "Allow" tap.
