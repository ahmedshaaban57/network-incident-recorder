# Syncing this project to your Windows laptop

> `nir-sync.ps1` was first run on Windows on 2026-12-13 and works there after one fix. Results are in
> `PROGRESS.md` item 11. Sync only downloads: commits made on the laptop must be pushed with `git push`.

The cloud copy lives in the private GitHub repo `ahmedshaaban57/network-incident-recorder`.
Cloud work is pushed to the **`cloud-dev`** branch; `master` holds verified checkpoints.

## First-time setup (once)

Needs [Git for Windows](https://git-scm.com/download/win) and, to run the app, Python 3.10+.

```bat
cd "%USERPROFILE%\Desktop\Projects\Network Incident Recorder"
git clone https://github.com/ahmedshaaban57/network-incident-recorder.git
cd network-incident-recorder
git switch cloud-dev
```

Git will ask you to sign in to GitHub in a browser the first time (Git Credential Manager).
Then, optionally, turn on automatic sync:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\install-sync-task.ps1
```

## What the launchers do

| File | What it does | Changes files? |
|---|---|---|
| `SYNC_NOW.bat` | One safe sync now (below), shows the result | only by clean fast-forward |
| `CHECK_STATUS.bat` | Last sync result, last success time, task state, `git status`, last log lines | no |
| `START_PROJECT.bat` | Sync, then start the local web viewer at http://127.0.0.1:8765/ | creates `demo.db` if missing |

## What one sync does (`scripts\windows\nir-sync.ps1`)

1. Skips if another sync is running (lock file; ignored when that sync is no longer alive).
2. Checks `github.com:443` is reachable; if not, stops (`OFFLINE`).
3. Checks the folder is the nir repo and `origin` is the private nir repo.
4. `git fetch --prune origin` (does not touch your files).
5. Stops if you are not on `cloud-dev`, or have uncommitted changes (`SKIPPED`).
6. Stops if your branch and the cloud have both moved on (`DIVERGED`), without merging.
7. Otherwise `git merge --ff-only origin/cloud-dev` (`UPDATED`).

It never resets, force-pushes, deletes, stashes, overwrites a conflicting file or runs any
downloaded code. Logs: `.nir-sync\sync.log`; last result `.nir-sync\status.txt`; last success
`.nir-sync\last-success.txt` (the folder is git-ignored).

The Scheduled Task `nir-sync` runs at your logon, about a minute after a network connects, and
every 2 hours, as your user, hidden, no admin rights. Installing again replaces it (no duplicates).

## Disable automatic sync

Any one of these:

- `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\uninstall-sync-task.ps1`
- Task Scheduler > Task Scheduler Library > `nir-sync` > right-click > **Disable** (or Delete)
- `schtasks /Change /TN nir-sync /DISABLE`

`SYNC_NOW.bat` keeps working afterwards.

## If a sync reports a problem (manual fallback)

- `SKIPPED: uncommitted changes`: `git add -A && git commit -m "my local work"` (or `git stash`), then `SYNC_NOW.bat`.
- `BUSY`: another sync is really running; wait a minute and try again. A lock left by a closed window
  is removed by itself (before 2026-12-22 it blocked for up to 30 minutes: "Another sync is running").
- `DIVERGED`: your local commits and new cloud commits both exist. Keep both:
  `git branch backup-local` (a bookmark of your work), then `git merge origin/cloud-dev`
  and resolve any conflicts by hand (`git status` lists them). Nothing is lost: your commits stay
  on the bookmark branch. If in doubt, ask a Claude session to do it and do not delete anything.
- `OFFLINE` / fetch errors: check the connection or run `git fetch` in a terminal to see the error.
- PowerShell blocked by policy: the launchers already pass `-ExecutionPolicy Bypass` for this
  script only; no system setting is changed.
