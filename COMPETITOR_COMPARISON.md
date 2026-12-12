# Competitor and open-source comparison

Audit of commit `c164f92`, 2026-12-12. Versions and licenses come from `RESEARCH.md` (checked against official repositories on 2026-12-12 by the build session); I did not re-verify every release tag during this audit. "Run" means the tool was actually run in the project's lab. "Read" means documentation and source only.

مقارنة بالمنافسين والمشاريع المفتوحة. الإنجليزي الأول وبعده المصري. النسخ والرخص من `RESEARCH.md`. "Run" يعني اتشغّل فعلاً في المعمل، و"Read" يعني اتقرا عنه بس.

**Code reused from any of these projects: none.** `nir` uses only the Python standard library and SQLite. TShark is run as a separate program for pcaps.
**مفيش أي كود منقول من أي مشروع من دول.**

---

## 1. Projects researched or used

### English

| Project | Official repository | Purpose | License | Run/Read | Strengths | Weaknesses (for this problem) | What we learned | What nir does independently | Shortcoming nir addresses | Advantage it still has over nir |
|---|---|---|---|---|---|---|---|---|---|---|
| curl 8.5.0 | https://github.com/curl/curl | HTTP client with `--write-out` phase timings | curl (MIT-style) | Run | accurate per-request phases incl. lost DNS query | one request at a time, no correlation | C1, C2, T2/C3 | curl converter; reuse → `skipped` | `time_connect=0` on reuse looks like 0 ms | measures directly, no capture needed; ubiquitous |
| Wireshark / TShark 4.2.2 | https://gitlab.com/wireshark/wireshark | packet dissector | GPL-2.0-or-later | Run (via REA and our converter) | ground truth, thousands of protocols, TLS | per-transaction `dns.time`; no request-level view | T1, T2, T3 | pcap converter, retry chaining | `dns.time` misses Go retries (T3) | decodes far more, incl. TLS; GUI; mature |
| mitmproxy 12.3.1 | https://github.com/mitmproxy/mitmproxy | intercepting proxy, HAR export | MIT | Run | sees decrypted HTTPS; scripting | HAR timings overlap (M1) | M1 | HAR converter, `dns+tcp` | HAR `time` double counts | live interception, editing, TLS |
| Grafana k6 v2.4.0 | https://github.com/grafana/k6 | load testing | AGPL-3.0 | Run | generates load, rich metrics | DNS hidden in `blocked` (K1) | K1 | k6 converter, `dns+wait` | wrong attribution of DNS | load generation, CI integration, cloud |
| blackbox_exporter 0.30.0 | https://github.com/prometheus/blackbox_exporter | synthetic probes | Apache-2.0 | Run | continuous, alerting, correct DNS timing | no request ids, no wire view | used as independent check | blackbox converter | can't be joined with wire evidence by itself | always-on monitoring and alerting |
| Zeek 9.0.2 | https://github.com/zeek/zeek | passive network monitor | BSD-3-Clause | Run (offline over lab pcaps, under REA) | always-on, small logs, many protocols | no handshake end or response time in default logs (Z4); misleading DNS rows (Z1, Z3) | Z1–Z5 | Zeek converter + optional site policy | misleading DNS rows; conn duration ≠ latency | passive sensor at line rate, scripting, huge ecosystem |
| Jaeger | https://github.com/jaegertracing/jaeger | distributed tracing | Apache-2.0 | Read | app-side spans across services | no network phases | trace ids are the best join key | - | - | real tracing UI and storage |
| OpenTelemetry Collector | https://github.com/open-telemetry/opentelemetry-collector | telemetry pipeline | Apache-2.0 | Read | standard, vendor-neutral | app-level | planned importer | - | - | industry standard |
| Grafana Tempo | https://github.com/grafana/tempo | trace store | AGPL-3.0 | Read | cheap trace storage | app-level | - | - | - | scale |
| Pixie | https://github.com/pixie-io/pixie | eBPF auto-telemetry for Kubernetes | Apache-2.0 | Read | no code changes, live | Kubernetes-only | eBPF is a future collector option | - | - | live, automatic |
| Arkime | https://github.com/arkime/arkime | full packet capture + index | Apache-2.0 | Read | stores and searches all packets | heavy storage; no phase reasoning | nir keeps edges + references instead of packets | - | - | full packet retention and search |
| ntopng | https://github.com/ntop/ntopng | traffic analytics | GPL-3.0 (community) | Read | real-time dashboards | flow level, not request phases | - | - | - | real-time UI |
| Elastic Beats (Packetbeat) | https://github.com/elastic/beats | wire-level app metrics | Apache-2.0 outside `x-pack`; Elastic License (source-available) inside | Read | ships to Elasticsearch | needs the Elastic stack | licensing caution | - | - | full search/dashboards |
| httpstat (reorx) | https://github.com/reorx/httpstat | curl phase visualiser | MIT | Read | simple, nice output | single request | waterfall idea | web waterfall | - | instant one-liner |
| httpstat (davecheney) | https://github.com/davecheney/httpstat | Go phase visualiser | MIT | Read | same | same | - | - | - | same |
| httptap | https://github.com/ozeranskii/httptap | phase-by-phase HTTP CLI | Apache-2.0 | Read | modern CLI | single request | - | - | - | instant measurement |
| Kentik | (proprietary SaaS) | network observability | proprietary | not evaluated | enterprise scale | cost, closed | - | - | - | everything enterprise |
| REA (rea-agents) 7.1.0 | https://github.com/morluto/rea | reverse-engineering MCP server | MIT | Used as an analysis tool | 285 tools, evidence ids | not a product dependency | the 12 findings | - | - | - |

### العربي (مصري)

الجدول فوق فيه كل مشروع: رابطه الرسمي، بيعمل إيه، رخصته، اتشغّل ولا اتقرا عنه، نقط قوته وضعفه، اتعلمنا منه إيه، وعملنا إيه بنفسنا، وإيه اللي هو لسه أحسن مننا فيه. أهم النقط:
- **curl:** بيقيس طلب واحد بدقة، بس ما بيربطش حاجات ببعض. اتعلمنا منه C1 و C2. **لسه أحسن مننا** في إنه بيقيس مباشرة من غير تسجيل.
- **Wireshark/TShark:** الحقيقة على مستوى الباكت، وبيفك آلاف البروتوكولات. اتعلمنا T1 و T3. **لسه أحسن مننا** بكتير في فك البروتوكولات و TLS، وعنده واجهة رسومية.
- **mitmproxy:** بروكسي بيشوف HTTPS بعد فك التشفير. اتعلمنا M1. **لسه أحسن** في التعديل والاعتراض المباشر.
- **k6:** بيعمل ضغط (load). اتعلمنا K1. **لسه أحسن** في توليد الضغط وربطه بـ CI.
- **blackbox_exporter:** مراقبة مستمرة وتنبيهات. **لسه أحسن** في المراقبة على طول.
- **Zeek:** بيراقب الشبكة على طول بملفات صغيرة. اتعلمنا Z1 لـ Z5. **لسه أحسن** كـ sensor شغال على طول وفيه لغة scripting وبيئة كبيرة.
- **Jaeger و OpenTelemetry و Tempo و Pixie و Arkime و ntopng و Packetbeat و httpstat و httptap:** اتقرا عنهم بس. كل واحد أقوى مننا في شغلته (تتبع التطبيقات، تخزين الباكتات، dashboards).
- **Kentik:** تجاري ومقفول، ما اتقيّمش.

---

## 2. Comparison matrix (strongest competitors)

### English

Legend: **Better** = nir does it better, with evidence. **Equal**. **Worse**. **Unverified** = not tested.

| Capability | nir | TShark | Zeek | curl / httpstat | k6 | blackbox_exporter | Evidence |
|---|---|---|---|---|---|---|---|
| Per-request phase breakdown from several sources at once | **Better** | Worse (per packet) | Worse (per conn, no response time) | Worse (one source) | Worse | Worse | demo section 3, `examples/upstream-comparison.md` |
| Correct DNS time when a Go client retries with a new id | **Better** | Worse (T3: 0.4 ms) | Worse (Z2) | Equal (curl correct) | Worse (K1: 0) | Equal (correct) | `test_compare.py`, `test_zeek.py` |
| Refuses to guess missing evidence (`unknown`) | **Better** | n/a | n/a | n/a | n/a | n/a | `test_missing_dns_start_is_unknown_not_estimated` |
| Traceability of every number to file:line / frame | **Better** | Equal (frames) | Worse | Worse | Worse | Worse | `test_every_event_traces_to_source_line` |
| Checking incident claims against evidence | **Better** (no competitor does it) | - | - | - | - | - | `test_claims_kept_separate_from_observations` |
| Live capture / always-on | Worse (none) | Better | Better | Worse | n/a | Better | - |
| Protocol coverage (TLS, HTTP/2, QUIC, ...) | Worse | Better | Better | Equal for HTTP | Equal | Equal | - |
| TLS timing | Worse (only from tools) | Better | Better | Better | Better | Better | - |
| Load generation | Worse (none) | - | - | - | Better | - | - |
| Alerting | Worse (none) | - | Better (scripts) | - | Better (thresholds) | Better | - |
| Ease of install on Windows | Unverified | Better (installer) | Worse | Better | Better | Equal | - |
| User interface | Worse (CLI + basic page) | Better (GUI) | Worse (logs) | Equal | Equal | Worse | - |
| Scale (very large captures, many branches) | Unverified (120k events: 3.2 s import) | Better | Better | n/a | Better | Better | §9 of PROJECT_AUDIT.md |
| Maturity / community | Worse (one day old) | Better | Better | Better | Better | Better | - |

**Honest conclusion:** nir is better at exactly one thing: **reconciling several kinds of evidence for one incident, correctly and with proof.** It is worse at almost everything else, because the other tools are specialised and mature. Its value is as the layer on top of them, not as a replacement.

### العربي (مصري)

الجدول فوق بيقارن `nir` بأقوى المنافسين في كل قدرة. **Better** يعني `nir` أحسن (وعليه دليل)، **Equal** زيه، **Worse** أسوأ، **Unverified** ما اتجربش.

`nir` **أحسن** في: تقسيم الطلب لمراحل من أكتر من مصدر مع بعض، حساب الـ DNS صح لما برامج Go تعيد المحاولة، رفض التخمين، ربط كل رقم بمصدره، ومراجعة ادعاءات الناس على الأدلة (ودي مفيش منافس بيعملها).

`nir` **أسوأ** في: التسجيل المباشر، عدد البروتوكولات اللي بيفهمها، توقيت TLS، توليد الضغط، التنبيهات، الواجهة، والنضج (عمره يوم واحد).

**ما اتجربش:** سهولة التثبيت على Windows، والأداء على حجم كبير جداً.

**الخلاصة بصراحة:** `nir` أحسن في حاجة واحدة بس: **إنه يوفّق بين أنواع أدلة مختلفة لحادثة واحدة، صح ومعاه الإثبات.** وأسوأ في أغلب الباقي لأن الأدوات التانية متخصصة وناضجة. قيمته إنه طبقة فوقيهم، مش بديل ليهم.

---

## 3. Licensing notes for commercial use

### English

- `nir`: MIT, no third-party Python dependencies: commercially friendly.
- TShark (GPL-2.0): running it as a separate program is a common and generally accepted pattern. **Shipping** it inside a nir installer means distributing GPL software (source offer, license text). Get legal advice before bundling.
- k6 and Grafana Tempo (AGPL-3.0): only run or read, not bundled. Bundling them or offering them as a network service carries AGPL obligations.
- Elastic `x-pack` (Elastic License): source-available, not open source; avoid copying.
- Zeek (BSD-3-Clause), Jaeger, OpenTelemetry, Pixie, Arkime, blackbox_exporter (Apache-2.0), mitmproxy (MIT): permissive.

### العربي (مصري)

- `nir` رخصته MIT ومفيهوش مكتبات خارجية، فده كويس للبيع.
- TShark رخصته GPL-2.0: تشغيله كبرنامج منفصل طريقة شائعة ومقبولة، بس لو **حطيته جوه** installer بتاعنا يبقى بنوزع برنامج GPL ولازم نوفر الكود والرخصة. استشير محامي قبلها.
- k6 و Tempo رخصتهم AGPL-3.0: احنا شغلناهم أو قرينا عنهم بس. لو ضمّناهم أو قدمناهم كخدمة على النت، فيه التزامات.
- Elastic `x-pack`: كوده متاح للقراءة بس مش مفتوح المصدر؛ ما ننقلش منه.
- Zeek و Jaeger و OpenTelemetry و Pixie و Arkime و blackbox_exporter و mitmproxy: رخص متساهلة.
