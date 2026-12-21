# ROADMAP: make NIR ready for real use and for GitHub

Written 2026-12-20 from Ahmed's overnight instructions (copied below word for word, apart from
headings). It replaces the older `docs/archive/DEVELOPMENT_ROADMAP.md`. Status of each phase is at the
bottom and in `docs/OVERNIGHT_REPORT.md`.

## Goal

Make NIR ready for real use by anyone and ready for GitHub. That means a simple GUI, a one-click
run on Windows, much harder independent tests that prove it really finds where a request got
slow, a clear README with screenshots, green CI, and no code in the repo that isn't ours.

## Where we are (2026-12-20)

PR 3 (Sysmon importer) and PR 4 (QUIC/HTTP3) are green and waiting for Ahmed's review. Build the
new work on top of them and tell Ahmed the order to merge them.

## Phases (in order; each phase is its own PR, or a few PRs if it is big)

1. **Cleanup.** Remove anything that isn't our code or isn't needed: copied code from other
   tools, overnight logs, old status/handoff files (move REA evidence to docs/evidence), and fix
   the known ResourceWarning. List what you removed and why. Make a table of every dependency and
   tool it calls (TShark etc.) and its license (don't choose our license). Tell me if anything
   that isn't ours is still in git history.

2. **Competitor study, then improve our code** (new phase, before the hard tests). Pick 7 to 10
   real tools that do the same job as NIR, for example Zeek, Suricata, Arkime, Zui (Brim),
   NetworkMiner, ntopng, TShark, and closed tools with a legal free or trial version. For
   open-source tools, read their source code and docs to see how they solve each problem and
   where they fail. For closed tools, check each license first: if the terms forbid reverse
   engineering, study only its documented behavior and its outputs, not its insides, and tell me
   which tools that was. For the closed tools that allow it, don't run REA yourself: write
   docs/rea-requests.md with the exact file or app to analyze and the questions to answer, and I
   will run REA on them through Gemini CLI on my laptop and paste the results back to you. Write
   docs/COMPETITOR_STUDY.md with a table: what each tool does, its strengths, its weaknesses,
   bugs or gaps you found, and where we are better or worse. Then a list of improvements for our
   project, each marked must-have or nice-to-have, plus anything that belongs in Future work.
   Take ideas only, never copy code from any tool. Every tool that can run locally becomes an
   extra independent oracle in the hard tests. Don't stop after the study: implement the
   must-have improvements, one PR each, not merged, then go on to the hard tests. Leave the
   nice-to-have ones for my review.

3. **Hard test suite** in tests/hard/ with independent oracles, plus an honest report
   HARD_TESTS_REPORT.md with real pass/fail numbers. Every failure gets a root cause. Nothing
   skipped silently.
   - Known-answer lab: in Linux network namespaces (cloud, and WSL on my laptop), add known delays
     with tc netem (slow DNS, high TCP RTT, slow TLS, slow server TTFB, packet loss,
     retransmissions) and real clients (curl, Chrome headless). NIR must blame the right phase
     every time, within a stated tolerance.
   - Compare NIR's per-phase numbers with independent tools on the same traffic: TShark/Wireshark's
     own timings, curl -w, and the browser's HAR.
   - Public real captures (for example Wireshark sample captures, CyberDefenders,
     splunk/attack_data), including QUIC, IPv6, out-of-order, truncated and very large files.
   - Honesty test: delete events from the evidence and check that NIR says "unknown" and never
     guesses.
   - Malformed, corrupt and huge inputs (fuzzing every importer): no crash, a clear message.
   Don't stop after this phase: write the report, then go straight on to the fixes.

4. **Fix what the hard tests found**, one PR per real bug, then re-run the whole hard suite and
   update the report.

5. **Simple GUI**: build on the existing local viewer (127.0.0.1). Input: drag and drop a file
   (pcap/pcapng, HAR, curl output, Sysmon export) and pick branch and service. Simple view: one
   plain-English answer like "Most of the delay was TLS to collector.example.com: 447 ms", with
   the slowest connections listed. A "More details" view: the timeline per request, each phase
   explained in plain words, where every number came from (file and packet/line), and what
   "unknown", "*" and "~" mean. Don't add any new dependency tonight; put it on the downloads list.

6. **One-click run on Windows**: one START_NIR.bat that sets everything up the first time and
   opens the GUI in the browser, with a clear message if Python or TShark is missing. Put the
   laptop test on the morning list.

7. **GitHub-ready**: a README that says what it does, a 3-step quick start, screenshots of the
   simple and details views, the hard-test results table and honest limitations. CI green on
   Windows and Linux, running the normal tests and the hard tests (the heavy ones on a schedule
   if needed). Tag a release candidate. Add a "Future work" section to the README that lists
   these planned features, which are not built yet: a data collector running in each branch,
   multiple users and an API, and a 2.0 enterprise edition. Explain that the plan is to first
   ship one strong version anyone can use, then add these as a new stage, so the hard tests find
   problems before the project grows.

8. **Last, not now:** license and making the repo public.

## How we work (overnight mode)

- Ahmed is asleep; do not stop to ask. Find where we stopped (this file, docs/plans/, open PRs,
  git log), then work through every remaining phase in order.
- For each phase: plan it on Opus in `docs/plans/phase-N.md`, have a Sonnet subagent build exactly
  that plan, review it on Opus, re-run all tests, fix what the review found before moving on.
- Each phase is its own new PR (or a few), stacked on the previous one, never merged.
- Where a phase says to stop or to send something, write it to its file and keep going.
- Where Ahmed would have to decide: pick the safer reasonable choice, write it in
  `docs/DECISIONS.md` and keep going.
- Skip anything only Ahmed can do (a merge, a laptop run, REA in Gemini CLI, a capture from him)
  and put it on the morning list.
- Downloads: pre-approved only for well-known trusted open-source **test** tools installed in the
  cloud machine (never the laptop), from the official source, never added to runtime
  dependencies, and under 1 GB in total for the night. Check size first, keep a running total,
  log name/size/source/license in `docs/DECISIONS.md`. Everything else is marked
  WAITING FOR DOWNLOAD and listed at the end.
- Do not choose a license or make the repo public.
- At the end write `docs/OVERNIGHT_REPORT.md` and send it in short Egyptian Arabic with four
  sections: phases done (PR links, real test numbers); not finished and why; downloads installed
  (+ total) and a numbered waiting table ending with "Reply with the numbers you approve, for
  example OK 1, 3."; what else needs Ahmed (merge order, laptop runs, decisions).

## Status

| Phase | Status | PR |
|---|---|---|
| Start (PR 3 + PR 4 merged locally as the base) | done, 151 tests run, 150 OK, 1 skipped | base of phase 1 |
| 1 Cleanup | done: archive, evidence moved, license table, history audit | #5 |
| 2 Competitor study + must-haves | done: 10 tools studied, 5 must-haves built, 7 nice-to-haves left for review | #6, #7-#11 |
| 3 Hard tests | done: 3009 cases, first report (2288 pass / 676 fail / 45 not run) | #12 |
| 4 Fixes | done: E1, F1-F6, H1, O1, B1 (partly), L1, L2; re-run 2947 pass / 17 fail / 45 not run, every failure root-caused | #13-#18 |
| 5 GUI | done: drop a file, one plain answer, More details | #19 |
| 6 START_NIR.bat | done, CI-tested on Windows; laptop test is on the morning list | #20 |
| 7 GitHub-ready | done: README with screenshots and results, weekly hard-test CI; tag v0.4.0-rc1 waits for Ahmed (the cloud may not push tags) | #21 |
| 8 License, public | MIT chosen by Ahmed 2026-12-21; Ahmed makes the repository public himself | |
