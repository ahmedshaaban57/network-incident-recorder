# Third-party software, tools and data

NIR itself (`nir/`) uses only the Python standard library and SQLite. Everything else here is either
a program NIR calls, a tool used only in the test lab, test data, or development tooling. Stallmark's
own code is under the MIT license ([LICENSE](../LICENSE)). Copied text and data keep their own:
the Sysmon samples are Apache-2.0 ([copy](../fixtures/sysmon/attack_data/LICENSE)) and the REA tool
lists in `docs/evidence/` are MIT ([copy](evidence/REA-LICENSE.txt)).

Licenses were checked on 2026-12-20, and the versions on 2026-12-28, against: the npm registry and lockfiles, PyPI metadata, the
`LICENSE`/`COPYING` file in each project's official GitHub repository (raw file), the Go module proxy
(LICENSE text inside each module zip), and the Debian copyright files of the installed packages.
"Version used" is what the repo pins or what the evidence records. "unverified" means no official
source could be read here.

| name | role | version used | license | where referenced |
|---|---|---|---|---|
| Python standard library (CPython) | runtime | 3.13 here; the suite also ran on 3.10, 3.14 and 3.15; `requires-python >=3.10` | PSF-2.0 | all of `nir/` |
| SQLite (via `sqlite3` module) | runtime | 3.53.1 here (whatever Python ships) | public domain | `nir/store.py` |
| TShark / Wireshark | called at runtime (pcap import), separate program, never linked or bundled | 4.2.2 and 5.0.1 (use 5.0.1, 4.6.11 or newer: they close 17 security holes) | GPL-2.0-or-later (Debian: GPL-2+; `COPYING` is GPLv2 with "any later version") | `nir/adapters/pcap.py`, tests, REA transcripts |
| Windows `wevtutil` | called at runtime only on Windows by the user (Sysmon export); output imported | part of Windows | Microsoft, part of Windows (not redistributed) | `docs/SYSMON.md`, `nir/adapters/sysmon.py` |
| Web browser (user's own) | runtime (viewer, `nir serve`) | any | each browser's own | `nir/web.py`, README |
| curl | test-lab only (client, `curl -w` timings) | 8.5.0 | curl license (MIT-style; `COPYING`) | `lab/*`, `nir/adapters/curl.py`, tests |
| tcpdump | test-lab only (recording) | 4.99.4 | BSD-3-Clause (some files 4-clause, see its copyright file) | `lab/*.sh` |
| iproute2 (`ip`, `tc`) | test-lab only (namespaces, netem) | 6.1.0 | GPL-2.0 (Debian copyright file; upstream `COPYING`) | `lab/*.sh` |
| mitmproxy (`mitmdump`) | test-lab only (HAR recording) | 12.3.1 | MIT | `lab/har_inner.sh`, `lab/run_har_capture.sh` |
| k6 | test-lab only (upstream comparison); used as a separate program | v2.4.0 | AGPL-3.0 (`LICENSE.md`) | `lab/k6_scenario.js`, `lab/compare_inner.sh`, `tools/compare_upstream.py` |
| blackbox_exporter | test-lab only (upstream comparison) | 0.30.0 | Apache-2.0 | `lab/blackbox.yml`, `lab/compare_inner.sh` |
| Zeek | test-lab only (upstream comparison; official image fetched by digest, run by chroot) | 9.0.2 | BSD-3-Clause (`COPYING`) | `tools/fetch_zeek.sh`, `lab/run_zeek*.sh`, `lab/zeek/` |
| Playwright (`playwright-core`) | test-lab only (drives Chrome for HAR) | 1.66.1 (`tools/browser/package.json`) | Apache-2.0 (lockfile and repo `LICENSE`) | `tools/browser/`, `lab/chrome_har.mjs` |
| Google Chrome / Chromium (headless) | test-lab only | Chrome 158.0.8127 (recorded in evidence) | Chrome: Google Terms of Service (proprietary, not redistributed); Chromium source: BSD-3-Clause | `lab/browser_inner.sh` |
| Go toolchain | dev tooling (builds `tools/otel-lab`) | 1.26.0 in `go.mod` (1.27.5 installed here) | BSD-3-Clause (`LICENSE` in golang/go) | `tools/otel-lab/` |
| aioquic | test-lab only (QUIC client and server) | 1.10.0 (`lab/quic-requirements.txt`, the only pinned package) | BSD-3-Clause (PyPI metadata and repo) | `lab/quic_*.py` |
| rea-agents (REA) | dev tooling (research transcripts only) | 7.2.0 (`tools/rea/package.json`) | MIT (`npm view rea-agents@7.2.0 license`; repo `LICENSE`) | `tools/rea/`, `tools/rea_mcp.py`, `.mcp.json`, `docs/evidence/rea-*` |
| splunk/attack_data (3 Sysmon `.log` files) | test data (unchanged, with `SOURCES.md`) | commit 1ab5319331 | Apache-2.0 (repo `LICENSE`) | `fixtures/sysmon/attack_data/` |

## Go modules in `tools/otel-lab` (test-lab only; built locally, binaries are gitignored)

Direct dependencies first, then indirect ones from `go.mod`/`go.sum`. Licenses read from the
LICENSE file inside each module zip on the Go proxy.

| module | version | license |
|---|---|---|
| go.opentelemetry.io/otel, otel/sdk, otel/metric, otel/trace, otel/log, otel/exporters/otlp/otlptrace, otel/exporters/otlp/otlptrace/otlptracehttp | v1.48.0 (log: v1.48.0) | Apache-2.0 |
| go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp, .../httptrace/otelhttptrace | v0.73.0 | Apache-2.0 |
| go.opentelemetry.io/collector/pdata, collector/featuregate | v1.73.0 | Apache-2.0 |
| go.opentelemetry.io/auto/sdk | v1.2.2 | Apache-2.0 |
| go.opentelemetry.io/proto/otlp | v1.12.0 | Apache-2.0 |
| github.com/go-logr/logr, go-logr/stdr | v1.4.4, v1.2.2 | Apache-2.0 |
| github.com/modern-go/concurrent, modern-go/reflect2 | pseudo-versions | Apache-2.0 |
| google.golang.org/grpc | v1.86.0 | Apache-2.0 |
| google.golang.org/genproto/googleapis/api, .../rpc | 20261221170044 | Apache-2.0 |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/grpc-ecosystem/grpc-gateway/v2 | v2.35.0 | BSD-3-Clause |
| golang.org/x/net, x/sys, x/text | v0.65.0, v0.51.0, v0.45.0 | BSD-3-Clause |
| github.com/cenkalti/backoff/v7 | v7.0.3 | MIT |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| github.com/felixge/httpsnoop | v1.1.0 | MIT |
| github.com/json-iterator/go | v1.1.12 | MIT |
| go.uber.org/multierr | v1.11.0 | MIT |
| github.com/hashicorp/go-version | v1.9.0 | MPL-2.0 (file-level copyleft; used unmodified, not redistributed) |

## aioquic's own dependencies (not pinned by NIR; resolved by `pip` when you install aioquic)

Latest versions seen on PyPI on 2026-12-28: certifi 2026.11.20 (MPL-2.0), cryptography 51.0.1
(Apache-2.0 OR BSD-3-Clause), pylsqpack 1.2.1 (BSD-3-Clause), pyOpenSSL 26.5.1 (Apache-2.0),
service-identity 26.1.0 (MIT). `lab/quic-requirements.txt` pins only `aioquic==1.10.0`, so these float.
Pinning them is a possible later hardening step.

## npm packages

`tools/browser/package.json`: one direct dependency, `playwright-core` 1.66.1 (Apache-2.0).
`tools/rea/package.json`: one direct dependency, `rea-agents` 7.2.0 (MIT). The lockfile has 195
more entries (REA's own tree); `node_modules/` is gitignored and never committed. License
fields in `tools/rea/package-lock.json`:
- almost all MIT, ISC, BSD-2/3-Clause, Apache-2.0, 0BSD, BlueOak-1.0.0, `(MIT OR WTFPL)`,
  `(MIT AND Zlib)`, `(Apache-2.0 AND BSD-3-Clause)`;
- **LGPL-3.0+**: `openpgp` 6.3.3;
- **LGPL-2.0 WITH WxWindows-exception-3.1**: `frida` 17.31.1 (optional dependency);
- `lzma-purejs` 0.9.3 says only "BSD" (variant not stated) and its nested `commander` 2.0.0 has **no
  license field in the lockfile** (unverified here; the upstream commander repo is MIT, but that was
  not checked for this exact version).
- `playwright-core` 1.65.2 (Apache-2.0) is also inside REA's tree, separate from our 1.66.1.

None of these is bundled with or imported by NIR; they matter only to someone who runs
`npm ci` in `tools/rea`.

Known problem (30 December 2026): `npm audit` reports `minimatch` 11.0.10 inside REA's own locked tree
([GHSA-p9q2-3w37-w9wr](https://github.com/advisories/GHSA-p9q2-3w37-w9wr), moderate: a crafted pattern takes long to compile).
7.2.0 is the newest `rea-agents`, and it fixes its own versions, so an override here has no effect. It does not
touch Stallmark, which installs no npm package.

Lab only, for the HTTP/2, HTTP/3 and Firefox tests, never shipped: Firefox 162 and geckodriver (both
MPL-2.0) and Node.js (MIT, with bundled parts under their own licenses).

## Notes

- TShark is GPL. NIR starts it as a separate process and reads its output; it does not link,
  import or ship any Wireshark code.
- k6 is AGPL-3.0. NIR only runs it in the lab and reads its JSON output.
- Python deps of NIR: none. `pyproject.toml` lists no runtime dependencies.
- Not verified: Windows `wevtutil` terms (Microsoft EULA, not checked here); the exact license
  variant of `lzma-purejs`; `commander` 2.0.0. Everything else above was read from an official source.
