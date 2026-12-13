# Remaining tasks

Ordered. Take the first unchecked item. Mark it done in this file and in `PROGRESS.md`.

## Backup and handoff

- [ ] Push `master` and `cloud-dev` to the private repo `ahmedshaaban57/network-incident-recorder`.
      Blocked until Ahmed creates the empty private repo (Claude sessions here cannot create repos).
- [x] (2026-12-13) Project copied to the laptop from the cloud bundle.
- [ ] Add `origin` on the laptop and run `SYNC_NOW.bat` once, after the GitHub repo exists.
- [ ] Optional: install the sync Scheduled Task (Ahmed; `scripts\windows\install-sync-task.ps1`).

## Development

Stages, efforts and acceptance criteria: `DEVELOPMENT_ROADMAP.md` (written by the audit thread);
audit findings: `PROJECT_AUDIT.md`. Stage 1 (v0.3) first:

1. [x] (done 2026-12-12, tests/test_unicode.py) Fix the UnicodeEncodeError on non-ASCII (Arabic) text: `encoding="utf-8"` where reports
       and outputs are written in `nir/cli.py`, and `sys.stdout.reconfigure(encoding="utf-8")`.
       Add a test with an Arabic claim. (START_PROJECT.bat sets `PYTHONUTF8=1` as a stopgap.)
2. [x] (done 2026-12-13) Fix the `ResourceWarning` the audit reports (database handles; see PROGRESS.md item 10).
3. [ ] Ask Ahmed to confirm that "branch" means a network site (README says so; unconfirmed).
4. [ ] CI on `windows-latest` and `ubuntu-latest` (GitHub Actions, free tier for private repos
       has limited minutes: ask Ahmed before enabling) running the 88 tests.
5. [ ] Stage 2 items in roadmap order: viewer upload, browser HAR under REA, OpenTelemetry
       importer, TLS timing, wheel/installer.

## Pending local tasks (need Ahmed's Windows laptop)

- Test `SYNC_NOW.bat`, `CHECK_STATUS.bat`, `START_PROJECT.bat` and the Scheduled Task on Windows.
  They were only simulated on Linux PowerShell 7 (see `PROJECT_STATUS.md`).
- Any REA capability that needs his local Windows environment (none identified yet).
