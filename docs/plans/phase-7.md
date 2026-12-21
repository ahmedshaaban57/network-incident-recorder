# Phase 7 plan: GitHub-ready

1. **README** rewritten for a newcomer, top to bottom:
   - what NIR does, in three sentences;
   - 3-step quick start (Windows: START_NIR.bat; Linux/macOS: `python3 -m nir dashboard`);
   - screenshots of the simple and details views (`docs/images/`, rendered from the synthetic
     example incident with headless Chromium at 2x, so they never show real data);
   - the hard-test results table after the phase-4 fixes, linking `docs/HARD_TESTS_REPORT.md`;
   - honest limitations (what NIR cannot see, design limits, big-file memory, userspace netem);
   - Future work: a collector in each branch, multiple users and an API, a 2.0 enterprise edition,
     and why they come later (ship one strong version first; the hard tests find problems before
     the project grows);
   - the older technical sections kept below, under "Reference".
2. **CI**: the normal suite already runs the light hard tests (`tests/test_hard_light.py`) on Linux
   (3.10, 3.13) and Windows. Add `.github/workflows/hard-tests.yml`: a weekly schedule plus manual
   run that installs tshark/tcpdump/iproute2 on Ubuntu and runs the heavy data part, and the lab
   part with `--quick` (root is available on GitHub runners), uploading `tests/hard/results/` as an
   artifact. Heavy runs are not on every push because the full data part takes about an hour.
3. **Release candidate** (could not be pushed from the cloud, 403; on the morning list): tag `v0.4.0-rc1` on the phase-7 branch head and create a GitHub
   pre-release pointing at it. The tag is on an unmerged branch (D-decision): the final tag waits
   until Ahmed merges the stack.
4. Version: `pyproject.toml` and `nir/__init__.py` say 0.4.0rc1.
5. Not in this phase: license and making the repo public (phase 8, Ahmed's choice).
