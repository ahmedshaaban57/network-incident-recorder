# Decisions made for Ahmed (overnight 2026-12-20)

Each one is the safer reasonable choice, made so the work could go on while Ahmed slept. Any of
them can be reversed in the morning.

| # | Phase | Decision | Why (safer choice) |
|---|---|---|---|
| D1 | start | All new work is stacked on a local merge of PR 3 (Sysmon) and then PR 4 (QUIC). The phase-1 PR targets PR 4's branch. Suggested merge order: PR 3, PR 4, then the phase PRs in number order. | PR 3 and PR 4 only clash in two text files (README.md, MORNING_REPORT.md); the resolved text (both sections kept) is in the merge commit on the phase-1 branch. Neither open PR was changed. |
| D2 | all | Stacked phase PRs use branches `claude/project-thread-5vxbdr` (phase 1) and `claude/project-thread-5vxbdr-pN...` for later phases. | One branch per PR is the only way to stack PRs. |
| D3 | 1 | Removed `license = {text = "MIT"}` from `pyproject.toml`. | Ahmed has not chosen a license (phase 8); declaring MIT in package metadata would claim one. |
| D4 | 1 | Old status/handoff notes were moved to `docs/archive/` with `git mv`, not deleted; links inside them were left as written. | History and content are kept; Ahmed can delete the folder. |
| D5 | 1 | Deleted `lab/out-compare/` and `lab/out-har/` although `lab/out-compare/` differs byte-wise from `evidence/compare/` (a different, older run that no test or doc used). `out-har` was byte-identical to `evidence/lab-har`. Lab scripts now default to the gitignored `lab/out/<name>/`. | Plan step D; both stay readable in git history. |
| D6 | 1 | Kept the REA tool catalogues (`docs/evidence/rea-*/00-tools-list.json`, MIT text from rea-agents) and did not rewrite history. | Allowed by REA's MIT license; trimming is Ahmed's call (see `docs/CLEANUP.md`). |
| D7 | 1 | `lab/quic-requirements.txt` pins only `aioquic`; its dependencies float. Recorded in `docs/THIRD_PARTY.md`, not changed. | Out of scope for cleanup. |

| D8 | 3-7 | The night was cut by two usage-limit pauses (00:51-05:22 and 05:35-23:01 UTC, then 23:30-04:03). To finish, phase 3's two parts ran as Sonnet subagents in parallel (separate git worktrees), and from phase 4 on I built the fixes directly instead of through a subagent (same plan files, same review and full test runs). | Finishing the phases mattered more than who typed the code; every change is still planned in docs/plans and tested. |

## Downloads installed in the cloud machine (pre-approved rules)

Running total must stay under 1 GB. Sizes are download sizes as reported by the package manager.

| Tool | Version | Size | Source | License | Used for |
|---|---|---|---|---|---|
| tshark, tcpdump, iproute2 (+26 apt deps) | 4.2.2 / 4.99.4 / 6.1 | 28.8 MB | Ubuntu 24.04 apt archive | GPL-2.0-or-later | existing tests, labs |
| Suricata (+66 apt deps) | 7.0.3 | 9.2 MB | Ubuntu 24.04 apt archive | GPL-2.0 | phase 3 oracle (retransmissions, flows) |
| Zeek (official image, pinned by digest, unpacked by tools/fetch_zeek.sh, run by chroot) | 9.0.2 | 165.7 MB | Docker Hub zeek/zeek@sha256:72ce114e | BSD-3-Clause | phase 3 oracle (conn/dns/ssl logs) |

**Running total: 203.7 MB** (Chromium headless and Node used in phase 3 were already in the cloud machine; nothing downloaded for them)

## Waiting for download (needs Ahmed's OK)

| # | Name | What it does | Phase | Size | Where | License |
|---|---|---|---|---|---|---|
