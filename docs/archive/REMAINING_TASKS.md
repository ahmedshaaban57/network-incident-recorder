# Remaining tasks

Ordered. Take the first unchecked item. Mark it done in this file and in `PROGRESS.md`.

## Backup and handoff

- [x] (2026-12-13) Pushed `master` and `cloud-dev` to the private repo `ahmedshaaban57/network-incident-recorder`.
- [x] (2026-12-13) Project copied to the laptop from the cloud bundle.
- [x] (2026-12-13) `origin` added on the laptop and the sync script run there.
- [ ] Optional: install the sync Scheduled Task (Ahmed; `scripts\windows\install-sync-task.ps1`).

## Development

Stages, efforts and acceptance criteria: `DEVELOPMENT_ROADMAP.md` (written by the audit thread);
audit findings: `PROJECT_AUDIT.md`. Stage 1 (v0.3) first:

1. [x] (done 2026-12-12, tests/test_unicode.py) Fix the UnicodeEncodeError on non-ASCII (Arabic) text: `encoding="utf-8"` where reports
       and outputs are written in `nir/cli.py`, and `sys.stdout.reconfigure(encoding="utf-8")`.
       Add a test with an Arabic claim. (START_PROJECT.bat sets `PYTHONUTF8=1` as a stopgap.)
2. [x] (done 2026-12-13) Fix the `ResourceWarning` the audit reports (database handles; see PROGRESS.md item 10).
3. [x] (2026-12-14) Ahmed confirmed: "branch" means a network site.
4. [x] (2026-12-14, approved by Ahmed) CI on Windows and Ubuntu (.github/workflows/tests.yml); green.
5. Stage 2 items:
   - [x] viewer upload + `nir add` (2026-12-14)
   - [x] browser HAR under REA (2026-12-12, Playwright/Chrome only)
   - [x] OpenTelemetry importer (2026-12-14, REA O1-O3)
   - [x] TLS timing (2026-12-14, REA L1-L2)
   - [ ] QUIC/HTTP3 handshake timing in pcaps (2026-12-16, REA Q1-Q4; PR open, not merged).
         Left: HTTP/3 app/transfer with a key log (needs an HTTP/3 + QPACK decoder), a Chrome
         capture with SSLKEYLOGFILE to confirm Q1 on Chrome, TShark 4.6 on the QUIC lab (CI).
   - [x] installer: INSTALL.bat + `pip install` wheel (2026-12-14). A single .exe (PyInstaller) is
         not done: INSTALL.bat needs Python, which the laptop has.
6. [ ] Next (Stage 2 leftovers / Stage 3): Firefox and DevTools-exported HAR under REA; HTTP/2 in
       TLS; Windows `pktmon` captures under REA (needs the laptop); per-branch collector (dumpcap
       ring buffer or live Zeek); baselines per branch.

## Pending local tasks (need Ahmed's Windows laptop)

- Run `INSTALL.bat` on the laptop (CI ran it on a clean GitHub `windows-latest` runner; green), then
  `START_PROJECT.bat` and the upload form with a real Wireshark capture.
- Test `CHECK_STATUS.bat` and the Scheduled Task on Windows (`SYNC_NOW.bat` worked on 2026-12-13).
- Any REA capability that needs his local Windows environment (none identified yet).
