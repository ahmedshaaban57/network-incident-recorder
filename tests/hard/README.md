# tests/hard: heavy test suite with independent oracles

Not part of `python3 -m unittest discover -s tests` (that stays fast). Plan: `docs/archive/plans/phase-3.md`.

```sh
sudo python3 -m tests.hard.run --part lab            # known-answer lab, full repetitions (~4 min)
sudo python3 -m tests.hard.run --part lab --quick    # 1 repetition per client (~1 min)
sudo python3 -m tests.hard.run --part lab --scenarios base,dns300
sudo python3 -m tests.hard.run --part all            # lab + data (data: tests/hard/data_main.py, "not built" -> NOT RUN)
python3 -m tests.hard.lab_report                     # regenerate tests/hard/REPORT_LAB.md from results/lab.json
```

Output: `tests/hard/results/<part>.json` (gitignored) and `tests/hard/results/summary.json` (committed from the run the
report quotes). Per-run artifacts (pcaps, relay ground-truth log, HAR, NIR output, Zeek/Suricata logs) go to
`tests/hard/results/lab/<scenario>-<client>-<rep>/` (gitignored). Every case ends as PASS, FAIL (with `root_cause_guess`)
or NOT RUN with a reason; nothing is skipped silently.

## Needs (root)
`ip` (netns, TUN via `/dev/net/tun`), `tcpdump`, `tshark` 4.x, `curl`, `openssl`, `unshare`; for oracles: Zeek (chroot
`/home/user/upstream/zeek-9.0.2/rootfs`, override with `ZEEK_ROOTFS`), `suricata`, node 22 + Playwright (`require('playwright')`,
Chromium). A missing oracle shows up as `oracle_not_run` in the run record; missing core tools make the whole part NOT RUN.
Namespaces are named `nirlab<pid>c` / `nirlab<pid>s` and removed afterwards (`ip netns list | grep nirlab` should be empty).

## Delay engines (`--engine auto|tun|netem`)
* **tun** (default when the kernel has no netem): `lab/tun_netem.py`, a userspace relay between two TUN devices in the
  client and server namespaces (10.77.0.1 / 10.77.0.2). Supports per-packet delay, random loss with a seed, drop the Nth
  matching packet, and matching on protocol/port/TCP flags/payload first byte. Logs every action to `relay.jsonl` (the ground truth).
* **netem**: real `tc qdisc ... netem` on a veth pair (`tests/hard/lab_engine.py: NetemEngine`). **Not run on the cloud
  machine (no `sch_netem`) and therefore untested.** It can express only: delay of all packets, delay of DNS answers (UDP sport 53),
  random loss. Scenarios needing byte-pattern or Nth-packet rules (`tls400`, `synloss`, `dataloss*`, `https-nokeys`) become NOT RUN
  with that reason; use `--engine tun` for them (it also works on WSL).

## Running on WSL with real netem (morning list)
1. WSL2 kernel needs `CONFIG_NET_SCH_NETEM` (the stock Microsoft kernel has it; check: `sudo ip netns add t && sudo ip netns exec t tc qdisc add dev lo root netem delay 1ms; sudo ip netns del t`).
2. Install the same tools (`apt install tshark tcpdump curl iproute2 openssl suricata`), Zeek (or the chroot) and node + playwright if you want those oracles.
3. `sudo python3 -m tests.hard.run --part lab --engine netem`, then `--engine tun` for the scenarios netem cannot express, and compare.
4. If the netem engine breaks, the error is in `NetemEngine._apply` (tc filter syntax): that part was written without being able to run it.

## Files
`run.py` runner/summary; `lab_main.py` the lab loop; `lab_engine.py` namespaces, engines, servers, captures; `lab_scenarios.py` the
scenario table; `lab_oracles.py` TShark/curl/HAR/Zeek/Suricata measurements; `lab_nir.py` NIR through its CLI; `lab_judge.py` pass rules
and tolerances; `lab_report.py` report generator and root-cause notes; `lab_notes.md` hand-written findings embedded in `REPORT_LAB.md`.
