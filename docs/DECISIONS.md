# Decisions made for Ahmed (overnight 2026-12-20)

Each one is the safer reasonable choice, made so the work could go on while Ahmed slept. Any of
them can be reversed in the morning.

| # | Phase | Decision | Why (safer choice) |
|---|---|---|---|
| D1 | start | All new work is stacked on a local merge of PR 3 (Sysmon) and then PR 4 (QUIC). The phase-1 PR targets PR 4's branch. Suggested merge order: PR 3, PR 4, then the phase PRs in number order. | PR 3 and PR 4 only clash in two text files (README.md, MORNING_REPORT.md); the resolved text (both sections kept) is in the merge commit on the phase-1 branch. Neither open PR was changed. |
| D2 | all | Stacked phase PRs use branches `claude/project-thread-5vxbdr` (phase 1) and `claude/project-thread-5vxbdr-pN...` for later phases. | One branch per PR is the only way to stack PRs. |

## Downloads installed in the cloud machine (pre-approved rules)

Running total must stay under 1 GB. Sizes are download sizes as reported by the package manager.

| Tool | Version | Size | Source | License | Used for |
|---|---|---|---|---|---|
| tshark, tcpdump, iproute2 (+26 apt deps) | 4.2.2 / 4.99.4 / 6.1 | 28.8 MB | Ubuntu 24.04 apt archive | GPL-2.0-or-later | existing tests, labs |

**Running total: 28.8 MB**

## Waiting for download (needs Ahmed's OK)

| # | Name | What it does | Phase | Size | Where | License |
|---|---|---|---|---|---|---|
