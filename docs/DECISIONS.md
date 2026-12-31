# Decisions made for Ahmed (overnight 2026-12-20)

Each one is the safer reasonable choice, made so the work could go on while Ahmed slept. Any of
them can be reversed in the morning.

| # | Phase | Decision | Why (safer choice) |
|---|---|---|---|
| D1 | start | All new work is stacked on a local merge of PR 3 (Sysmon) and then PR 4 (QUIC). The phase-1 PR targets PR 4's branch. Suggested merge order: PR 3, PR 4, then the phase PRs in number order. | PR 3 and PR 4 only clash in two text files (README.md, MORNING_REPORT.md); the resolved text (both sections kept) is in the merge commit on the phase-1 branch. Neither open PR was changed. |
| D2 | all | Stacked phase PRs use branches `claude/project-thread-5vxbdr` (phase 1) and `claude/project-thread-5vxbdr-pN...` for later phases. | One branch per PR is the only way to stack PRs. |
| D3 | 1 | Removed `license = {text = "MIT"}` from `pyproject.toml`. | Ahmed has not chosen a license (phase 8); declaring MIT in package metadata would claim one. **Closed 2026-12-21: Ahmed chose MIT.** |
| D4 | 1 | Old status/handoff notes were moved to `docs/archive/` with `git mv`, not deleted; links inside them were left as written. | History and content are kept; Ahmed can delete the folder. |
| D5 | 1 | Deleted `lab/out-compare/` and `lab/out-har/` although `lab/out-compare/` differs byte-wise from `evidence/compare/` (a different, older run that no test or doc used). `out-har` was byte-identical to `evidence/lab-har`. Lab scripts now default to the gitignored `lab/out/<name>/`. | Plan step D; both stay readable in git history. |
| D6 | 1 | Kept the REA tool catalogue (`docs/evidence/rea-7.1.0/00-tools-list.json`, MIT text from rea-agents) and did not rewrite history. The older 7.0.0 set was removed on 2026-12-30. | Allowed by REA's MIT license; trimming is Ahmed's call (see `docs/archive/CLEANUP.md`). |
| D7 | 1 | `lab/quic-requirements.txt` pins only `aioquic`; its dependencies float. Recorded in `docs/THIRD_PARTY.md`, not changed. | Out of scope for cleanup. |

| D8 | 3-7 | The night was cut by two usage-limit pauses (00:51-05:22 and 05:35-23:01 UTC, then 23:30-04:03). To finish, phase 3's two parts ran as Sonnet subagents in parallel (separate git worktrees), and from phase 4 on I built the fixes directly instead of through a subagent (same plan files, same review and full test runs). | Finishing the phases mattered more than who typed the code; every change is still planned in docs/plans and tested. |
| D9 | 4 | Added a check that refuses a JSON or XML file given as a packet capture, before TShark runs (fuzz finding F6, found when CI on PR 16/17 timed out with TShark 4.6). Put on the p4-memory branch (PR 16) and merged forward. | TShark 4.6 can read JSON itself and was slow on a deeply nested file; a capture never starts with `[`, `{` or `<`. The message names the right importer. |
| D10 | 4 | The re-run after fixes showed the L2 fix (PR 18) was incomplete: Chrome's spare connection sends no request at all. The second fix went on the same PR 18 branch. | Same bug, same PR. |
| D11 | 4 | Lab failures L3 (Chrome backup connection) and L4 (lab expected an RTO, Linux did a fast retransmit) stay counted as FAIL; test expectations were not changed after seeing results. The weekly CI job uses `tests/hard/check_known.py`, which lists every documented failure with its id, so it turns red only for a NEW failure. | Honest numbers. Ahmed can decide to rewrite L4's expectation. |
| D12 | 4 | Big-file speed: a second B1 fix (one-pass DNS placement, PR 16 branch). TShark's two-pass mode (`-2`) was kept although it is most of TShark's time. | Removing `-2` could change numbers in edge cases; not safe overnight without review. Listed as nice-to-have. |
| D13 | 7 | The release candidate is `v0.4.0-rc1` on the phase-7 branch head (not merged). The cloud session may not push tags or create releases (GitHub answered 403), so the tag is on the morning list for Ahmed. The final tag waits until the stack is merged. | A tag can be deleted; it merges nothing. |
| D14 | 6 | `START_NIR.bat` does not sync from GitHub (START_PROJECT.bat still does, for Ahmed's laptop) and uses `incidents.db` in the project folder, the same database as NIR.bat. | A one-click file for anyone must not run git; one database avoids "where did my data go". |
| D15 | 7 | README screenshots come from the synthetic example incident (`fixtures/`), never from a real capture. | No real addresses or names in a public README. |

## Downloads installed in the cloud machine (pre-approved rules)

Running total must stay under 1 GB. Sizes are download sizes as reported by the package manager.

| Tool | Version | Size | Source | License | Used for |
|---|---|---|---|---|---|
| tshark, tcpdump, iproute2 (+26 apt deps) | 4.2.2 / 4.99.4 / 6.1 | 28.8 MB | Ubuntu 24.04 apt archive | GPL-2.0-or-later | existing tests, labs |
| Suricata (+66 apt deps) | 7.0.3 | 9.2 MB | Ubuntu 24.04 apt archive | GPL-2.0 | phase 3 oracle (retransmissions, flows) |
| Zeek (official image, pinned by digest, unpacked by tools/fetch_zeek.sh, run by chroot) | 9.0.2 | 165.7 MB | Docker Hub zeek/zeek@sha256:72ce114e | BSD-3-Clause | phase 3 oracle (conn/dns/ssl logs) |

**Running total: 203.7 MB** (Chromium headless and Node used in phase 3 were already in the cloud machine; nothing downloaded for them)

## Decisions of 22 December 2026 (PR 26)

| Decision | Reason |
|---|---|
| D12 is replaced: TShark now reads a capture once (no `-2`) | Needed for speed and for reading parts. Results on the test captures stayed the same. |
| Big captures are divided by connection, not by size or time | Every connection stays whole in one part. Known limit: a QUIC connection that moves to another address may be divided. |
| Uploads in the viewer up to 2 GB, streamed to disk | Before, the whole file was held in memory. |
| The live check contacts the router and three public servers | Only on a click; the page names the addresses. No data from the user's files is sent. |
| START_NIR.bat syncs first, but only in a copy that already uses the sync | Ahmed wants the laptop and GitHub at the same version. A copy downloaded by someone else is never changed. |
| The desktop icon is made by a script, not shipped | A Windows shortcut holds the full path of the folder, which differs on every computer. |
| Windows ping through `iphlpapi.dll`, not `ping.exe` | `ping` and `ipconfig` print in the system's language. |
| Firefox and geckodriver downloaded for the lab (about 110 MB) | To test with the real Firefox. Lab only, not needed to use Stallmark. |

## Decision of 24 December 2026 (PR 29)

| Decision | Reason |
|---|---|
| TShark's `tcp.reassemble_out_of_order` is used only for connections that need it, and only when it shows at least as much | Without it, one swapped packet stops the decryption of a connection. With it everywhere, a packet that is really missing hides everything after it: `zeek-http_bro.org.pcap` would lose 5 numbers. A capture in good order is still read once. |

## Decisions of 24 December 2026 (network travel or server work)

| Decision | Reason |
|---|---|
| The split is an estimate inside the "Waiting for the server" step, not a sixth step | A phase holds measured times only. |
| The connection's own first round trip is used, never the average of other connections | Other connections may go to another machine or another way. In a HAR without connection names, the earlier connect to the same site and address is used and named. |
| A resent packet in the wait or in the handshake gives unknown | That time is neither travel nor work. |
| The server's bare TCP acknowledgements are read too, and only as a time on the packet they answer | They are the one sign of a trip that became slower after the connection opened. |

## Decision of 24 December 2026 (program names)

| Decision | Reason |
|---|---|
| Program names come from the recording itself, not from a tool of ours that watches the computer | Wireshark 5 already writes them down on Windows, Linux and macOS. Nothing new to install or run. |
| Wireshark 5.0.0 built in the cloud machine from the official source on GitHub (GPL-2.0-or-later) | Ubuntu has 4.2.2, which cannot read the names. Lab only. |

## Decisions of 28 December 2026 (connections without a request)

| Decision | Reason |
|---|---|
| A connection that provably carried no request is not the main answer if, before its slow step was over, a request to the same server had been sent over another connection and got its answer | On a Windows laptop, a spare HTTP/3 connection (584 ms) was named as the cause while the page loaded over another connection. |
| Otherwise it can still be the answer, after slow requests and after connections that never opened, and the page says that no request was sent on it | When a site does not open at all, a connection that hangs before any request may be the real problem. |
| Without decrypted packets, or with packets missing, nothing changes | Then nobody knows whether a request was sent. |

## Decisions of 28 December 2026 (finishing the project)

| Decision | Reason |
|---|---|
| A failed lookup is listed by itself only when nothing worked after it: not for one unanswered question, a name that worked within 10 seconds, or a name that was only a step (`h.test.lan` before `h.test`) | Windows and Linux try such names all the time. Calling them faults would cry wolf. |
| A request without an answer at the end of the recording gives "at least N ms" and no duration | The real wait is longer, and nobody knows how much. |
| For databases, SSH and other protocols only the opening is timed. The longest silence is shown as a clue | The converter cannot see where one question ends, so the server may have owed nothing. |
| The time of a CONNECT request is the proxy's, and is not split into network and server | The proxy looks the name up and connects by itself before it answers. |
| The viewer answers only requests addressed to an IP address, `localhost` or the name given with `--host` | A web site could point its own name at 127.0.0.1 and read the incidents (DNS rebinding). |
| Deleting asks first, and deletes only our own copies, never the reader's files | It cannot be undone. |
| Left out: recording all the time, alerts, accounts, an .exe | They make a different product (monitoring), or need a paid signing certificate to open without a Windows warning. |
| Python 3.10 still works although its support ended in October 2026 | Nothing newer is needed, and the suite passes on 3.10, 3.13, 3.14 and 3.15. |
| `START_PROJECT.bat` was removed | `START_NIR.bat` does the same and more; two start files confused the reader. |
| Old plans, reports and the clean-up list moved to `docs/archive/`; the long command reference moved from the README to `docs/REFERENCE.md` | A stranger should see only what is true today. Nothing was deleted. |
| The limit for the 427 MB capture stayed at 4 GiB when the new features went over it; the program was changed instead: a connection is stored in a smaller form, and the original lines are loaded only for the pages that show them | Raising a limit to make a test pass hides the problem. |
| Captures of more than 20,000 packets are read by up to four TSharks side by side (30 December) | TShark uses one core: 163,840 packets took 23 s and now take 15 s, with an identical result. Together they hold no more packets than one part did before. All UDP stays in one part, so a QUIC connection that changes its address is still whole. |
| TShark's output is read from a pipe, not from a temporary file (30 December) | The file was about six times the size of the capture. The time is the same. |
| A converted file over 1 MiB is kept as `.nir.jsonl.gz` (30 December) | 91 MB became 3 MB, and its line numbers stay valid. Small ones stay plain text, so anyone can open them. |
| The Word copies are made by `tools/make_word.py` and are not kept in the repository | A second copy of the same text would go out of date. |
