# Project audit: nir, the offline network incident recorder

Audit date: 2026-12-12 (started 09:45 UTC, finished about 14:45 UTC after a pause; 16:45 Cairo time).
Audited state: git commit `c164f92` (2026-12-12 09:51 UTC), which includes the Zeek importer (`db90022`), in `/mnt/project-files/network-incident-recorder/`. The first half of the audit ran on `ef44098` (before Zeek); every test and demo number below was re-run on `c164f92`.
Auditor: Claude (Opus 5.5), working in a separate audit thread.

> **How to read this document.** Every section is written in English first, then the same content in Egyptian Arabic (العامية المصرية). Technical words stay in English and are explained in Arabic. Every number in this document comes from a command I actually ran during the audit, or from a file in the repository whose name is given. Nothing is estimated unless it says "estimate".
>
> **إزاي تقرا الملف ده.** كل جزء مكتوب بالإنجليزي الأول، وبعده نفس الكلام بالعامية المصرية. الكلمات التقنية سايبها بالإنجليزي وبشرح معناها بالعربي. كل رقم هنا جاي من أمر أنا شغّلته بنفسي في المراجعة دي، أو من ملف في المشروع اسمه مكتوب جنبه. مفيش حاجة متخمّنة إلا لو مكتوب جنبها "تقدير".

Related documents (all in the project root):
[BEGINNER_GUIDE_EN.md](BEGINNER_GUIDE_EN.md) · [BEGINNER_GUIDE_AR.md](BEGINNER_GUIDE_AR.md) · [REA_ANALYSIS_REPORT.md](REA_ANALYSIS_REPORT.md) · [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md) · [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md)

**Concurrent work note.** Another thread added a Zeek 9.0.2 importer while this audit was running. It was committed (`db90022`, `c164f92`) before the audit finished, so it **is included** here and I re-ran everything on it. A separate backup thread is committing and pushing the repository in parallel. This audit changed no code; it only adds the six documents.

**ملاحظة.** فيه thread تانية ضافت Zeek importer (قارئ لملفات Zeek 9.0.2) وأنا شغال في المراجعة. الشغل ده اتعمله commit قبل ما أخلّص، فـ**هو داخل في المراجعة دي** وأنا شغلت كل الـ tests والـ demo تاني عليه. وفيه thread تالتة بتعمل commit و push للمشروع في نفس الوقت. أنا ما غيرتش أي كود، ضفت الست ملفات بس.

---

## 1. Project overview

### English

**What is it?** `nir` (Network Incident Recorder) is a small command-line program, written in Python, that answers one question an on-call engineer asks during an outage: **"Where did the delay start?"** When a request to a service (say `payments-api` at the `branch-north` office) is slow, the time is spent in one of five phases:

| Phase | Plain meaning | Analogy (sending a letter) |
|---|---|---|
| DNS | turning a name like `payments.example.com` into an IP address | looking up the address in the phone book |
| TCP | opening a connection to that IP (SYN, SYN-ACK) | walking to the building and knocking |
| TLS | agreeing on encryption | showing ID at the door |
| app (time to first byte) | the server thinking and starting to answer | the clerk reading your letter and starting to reply |
| transfer | the rest of the answer arriving | the clerk handing you all the pages |

`nir` takes **evidence files** that other tools already produce (packet captures, curl timing output, browser/proxy HAR files, k6 load-test output, Prometheus blackbox_exporter probes, Zeek logs, or its own simple JSON-lines event format). It stores them in a local SQLite database, rebuilds one timeline per request, and tells you which phase was slow. Every number it prints points back to the exact file and line (and for packet captures, the exact frame number) it came from.

**What problem does it solve?** In a real incident, people argue: "It's DNS!", "No, the backend is slow!". Each tool shows a different piece, uses different clocks, and some tools are misleading (this project proved two such cases, see REA findings K1 and T3). `nir` puts the pieces together honestly: if evidence is missing it says `unknown` instead of guessing, duplicates don't double-count, and claims people made in chat are checked against the timings but never treated as proof.

**Why is it important?** Slow requests cost money (failed payments, abandoned carts) and time (engineers chasing the wrong team). Blaming the wrong layer is one of the most common and expensive incident mistakes.

**Who would use it?** Network engineers, SREs and on-call engineers, NOC staff at companies with many branch offices, support engineers who receive "it's slow" tickets with a pcap attached, and people writing post-incident reviews.

**What can users do with it today?** Import evidence, see a per-request timeline, get a Markdown incident report, get per-phase statistics (median, p95, max), compare what different tools measured for the same request, and browse the results in a local web page.

**What makes it different?** Most tools either *measure* (curl, k6, blackbox_exporter) or *capture* (Wireshark, Zeek, Arkime). `nir` does neither; it *reconciles evidence after the fact*. Its specific differences, each backed by a test:
1. It refuses to guess: missing phases are `unknown`, reused connections are `skipped`, not `0 ms`.
2. It measures each source on its own clock and flags disagreements (`!`) instead of mixing them.
3. It corrects two verified upstream blind spots: k6 hiding DNS time inside `blocked` (K1), and TShark's `dns.time` missing Go-style DNS retries (T3).
4. Full traceability: every duration names `file:line` evidence.
5. It separates "what we observed" from "what people claimed".

It is **not** better than those tools at their own jobs. See [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md).

**Five realistic use cases**
1. **Branch office outage.** Users at `branch-north` say payments are slow. The NOC exports a 10-minute pcap from the branch router. `nir convert pcap` + `nir timeline` shows DNS took 2 seconds for some requests; the claim "the payments backend is down" is marked *not supported* for those requests.
2. **Load test that lies.** A k6 test shows `http_req_duration` of 3 ms but users wait 800 ms. Importing k6 output plus a pcap shows the time was DNS hidden in `blocked`.
3. **Support ticket with a HAR file.** A customer sends a browser or mitmproxy HAR. `nir` shows the slow request is `app` (server side), so the ticket goes to the backend team, not networking.
4. **Synthetic monitoring alert.** blackbox_exporter alerts; the on-call engineer imports the probe output and the curl check from the same branch to see whether they agree.
5. **Post-incident review.** After the incident, the team imports everything plus the chat claims and generates a Markdown report with evidence links for the review document.

### العربي (مصري)

**الأبلكيشن ده إيه بالظبط؟** `nir` (اختصار Network Incident Recorder، يعني "مسجّل حوادث الشبكة") برنامج صغير بيشتغل من سطر الأوامر (command line)، مكتوب بلغة Python. بيجاوب على سؤال واحد بيسأله المهندس اللي عليه الـ on-call (يعني المناوب) وقت المشكلة: **"التأخير بدأ فين؟"**. لما request (طلب) لخدمة زي `payments-api` في فرع `branch-north` يبقى بطيء، الوقت بيتصرف في واحدة من خمس مراحل (phases):

| المرحلة | معناها ببساطة | تشبيه (كأنك بتبعت جواب) |
|---|---|---|
| DNS | تحويل اسم زي `payments.example.com` لعنوان IP | تدوّر على العنوان في دليل التليفونات |
| TCP | فتح اتصال مع الـ IP ده (SYN و SYN-ACK) | تروح للعمارة وتخبط على الباب |
| TLS | الاتفاق على التشفير | توري البطاقة للأمن على الباب |
| app (لحد أول byte) | السيرفر بيفكر ويبدأ يرد | الموظف بيقرا جوابك ويبدأ يكتب الرد |
| transfer | باقي الرد بيوصل | الموظف بيسلّمك باقي الورق |

`nir` بياخد **ملفات أدلة (evidence)** أدوات تانية بتطلّعها أصلاً: packet captures (تسجيل للباكتات اللي ماشية على الشبكة)، مخرجات curl، ملفات HAR من المتصفح أو البروكسي، مخرجات k6 (أداة load test)، مخرجات blackbox_exporter (أداة مراقبة من Prometheus)، ملفات Zeek (أداة مراقبة شبكة بتسجل ملخص لكل اتصال)، أو صيغة بسيطة خاصة بيه اسمها JSON Lines. بيخزنهم في قاعدة بيانات SQLite محلية على جهازك، ويبني timeline (خط زمني) لكل request، ويقولك أنهي مرحلة كانت بطيئة. وكل رقم بيطبعه بيشاور على الملف والسطر اللي جه منه بالظبط (ولو pcap، بيقولك رقم الـ frame كمان).

**بيحل مشكلة إيه؟** وقت المشكلة الناس بتتخانق: "الـ DNS هو السبب!"، "لا، الـ backend بطيء!". كل أداة بتوري حتة، وكل واحدة ليها ساعتها، وفيه أدوات بتضلّل (المشروع ده أثبت حالتين، شوف K1 و T3 في تقرير REA). `nir` بيجمع الحتت دي بأمانة: لو فيه دليل ناقص بيقول `unknown` (مش معروف) بدل ما يخمّن، التكرار ما بيتحسبش مرتين، والكلام اللي الناس قالته في الشات بيتراجع على الأرقام بس عمره ما بيتعامل كدليل.

**ليه المشكلة دي مهمة؟** الـ requests البطيئة بتخسّر فلوس (مدفوعات بتفشل، عملاء بيمشوا) ووقت (مهندسين بيجروا ورا الفريق الغلط). إنك تلوم الطبقة الغلط من أشهر وأغلى الأخطاء وقت الحوادث.

**مين هيستخدمه؟** مهندسين الشبكات، الـ SRE (مهندسين اعتمادية المواقع)، المناوبين، فريق الـ NOC (غرفة مراقبة الشبكة) في الشركات اللي ليها فروع كتير، مهندسين الدعم اللي بيوصلهم تيكت "النظام بطيء" ومعاه pcap، واللي بيكتبوا تقارير ما بعد الحادثة (post-incident review).

**تقدر تعمل بيه إيه النهارده؟** تستورد الأدلة، تشوف timeline لكل request، تطلّع تقرير Markdown، تطلّع إحصائيات لكل مرحلة (الوسيط median، والـ p95 يعني القيمة اللي 95% من الطلبات تحتها، والأقصى max)، تقارن اللي قاسته أدوات مختلفة لنفس الـ request، وتتصفح النتايج في صفحة ويب محلية.

**إيه اللي بيميّزه؟** أغلب الأدوات يا إما *بتقيس* (curl، k6، blackbox_exporter) يا إما *بتسجّل* (Wireshark، Zeek، Arkime). `nir` مش ده ولا ده؛ هو *بيوفّق بين الأدلة بعد ما الحادثة تحصل*. الفروق دي كل واحدة عليها test:
1. ما بيخمّنش: المرحلة الناقصة `unknown`، والاتصال اللي اتعاد استخدامه `skipped` مش `0 ms`.
2. بيقيس كل مصدر بساعته لوحده، ولو اختلفوا بيحط علامة `!` بدل ما يخلطهم.
3. بيصلّح عيبين في أدوات تانية اتأكدنا منهم: k6 بيخبّي وقت الـ DNS جوه `blocked` (K1)، و`dns.time` في TShark ما بيشوفش إعادة محاولة الـ DNS بتاعة Go (T3).
4. كل رقم ليه مصدر: `file:line`.
5. بيفصل "اللي شفناه" عن "اللي الناس قالته".

هو **مش** أحسن من الأدوات دي في شغلها الأساسي. شوف [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md).

**خمس حالات استخدام واقعية**
1. **مشكلة في فرع.** الناس في `branch-north` بيقولوا الدفع بطيء. الـ NOC يطلّع pcap مدته 10 دقايق من راوتر الفرع. `nir convert pcap` وبعدين `nir timeline` يوري إن الـ DNS أخد ثانيتين في شوية requests، والادعاء "الـ backend واقع" يتعلّم عليه *not supported* (مش مدعوم بالأدلة) للـ requests دي.
2. **Load test بيكدب.** k6 بيقول `http_req_duration` = 3 ms بس اليوزر مستني 800 ms. لما تستورد مخرجات k6 مع pcap يبان إن الوقت كان DNS متخبّي في `blocked`.
3. **تيكت دعم معاه ملف HAR.** عميل بعت HAR من المتصفح أو mitmproxy. `nir` يوري إن الـ request البطيء مرحلة `app` (من ناحية السيرفر)، فالتيكت تروح لفريق الـ backend مش فريق الشبكات.
4. **إنذار من المراقبة.** blackbox_exporter طلّع alert؛ المناوب يستورد نتيجة الـ probe ونتيجة curl من نفس الفرع ويشوف هل متفقين.
5. **تقرير بعد الحادثة.** الفريق يستورد كل حاجة مع ادعاءات الشات ويطلّع تقرير Markdown فيه روابط للأدلة.

---

## 2. Current project status

### English

**Development stage:** late MVP / working prototype (pre-alpha). The analysis engine is complete and well tested for the MVP scope. It has no installer, no live capture, no authentication, and has never been run on Windows (only Linux, Python 3.13 during this audit).

**Production readiness:** **not production-ready.** Reasons: offline-only, single user, no packaging, one Unicode bug found in this audit (see "Broken"), Windows untested, and the parsers were validated on lab traffic, not on real enterprise captures.

#### Completion percentage and how it was calculated

There are two different numbers, and they must not be mixed:

**A. Original MVP** (the brief: import evidence, rebuild per-request timelines, report DNS/TCP/app delay with traceability, handle duplicates/out-of-order/missing evidence, keep claims separate, demo + tests, use REA to study upstream tools): **about 90%.** Every MVP requirement is implemented and has a passing test. The remaining ~10%: "branch = network site" interpretation still unconfirmed by you, Windows runnability unverified, and the Unicode-output bug.

**B. Full envisioned product** (something a team could deploy): **about 46% (estimate).** Weighted calculation:

| Area | Weight | Completion | Contribution | Basis |
|---|---|---|---|---|
| Core analysis engine (correlation, measurement, findings, claims) | 25% | 95% | 23.8 | all engine tests pass; known limits in §10 |
| Evidence importers | 20% | 62% | 12.4 | 6 sources done (pcap, curl, HAR, k6, blackbox, Zeek); OpenTelemetry, verified browser HAR, Suricata, NetFlow missing |
| Data collection (live capture / agents) | 15% | 5% | 0.8 | only a Linux lab recorder for testing |
| User interface | 15% | 35% | 5.3 | full CLI; read-only local web viewer; no upload, no GUI app |
| Packaging and platforms | 10% | 25% | 2.5 | `pyproject.toml` exists; Linux verified; no Windows launcher or installer |
| Team/enterprise (auth, multi-user, API, retention, alerting) | 15% | 5% | 0.8 | only a read-only JSON endpoint |
| **Total** | 100% | | **≈ 46%** | |

The weights are my judgement of how much each area matters for a deployable product; they are assumptions.

#### Counts

From the table below (26 rows): **20 implemented** features. Of those, **16 fully functional and verified**, **4 partially functional**. **6 missing** (planned or obviously needed). **1 broken** behaviour (Unicode output on non-UTF-8 systems). **Untested:** Windows execution, browser-generated HAR, TShark versions other than 4.2.2, real-world (non-lab) captures. **Experimental/simulated:** the synthetic incident fixture is hand-written data; the "real" captures are real traffic from real tools but in an isolated loopback lab, not a production network.

#### Feature table

| Feature | Status | Completion | Tested | What works | What is missing |
|---|---|---|---|---|---|
| JSONL event schema v1.1 + validation | 🟢 | 100% | yes (test_recorder) | strict fields, timezone required, unknown fields rejected | schema versioning/migration |
| Importer (dedupe, out-of-order, rejects, idempotent) | 🟢 | 100% | yes | duplicates by `event_id` or content; same file re-import skipped by SHA-256; bad lines listed with reason | streaming import of very large files (tested to 120k events) |
| SQLite store with raw-line traceability | 🟢 | 100% | yes | every event keeps path, line, raw text | retention / pruning; DB is ~485 bytes per event |
| Correlation (join) rules | 🟢 | 95% | yes | joins on `request_id` or uniquely bound `conn_id`; ambiguous cases listed | joins across branches/NAT; trace-context (W3C traceparent) |
| Per-phase measurement (observed / unknown / skipped / ambiguous) | 🟢 | 100% | yes | never estimates; composites `dns+tcp`, `dns+wait` | - |
| Multi-source agreement + clock offset | 🟡 | 80% | yes (test_curl, test_compare) | per-source clocks, `!` on disagreement > max(5 ms, 10%) | clock offset is reported, not corrected; no NTP-quality input |
| Claims vs observations | 🟢 | 100% | yes | claims stored apart, checked for timing consistency only | - |
| `timeline` (text and JSON) | 🟢 | 100% | yes | verified in audit | - |
| `report` (Markdown) | 🟡 | 90% | yes | verified in audit | **crashes writing non-ASCII text on non-UTF-8 locales** (see Broken) |
| `summary` (median / p95 / max) | 🟢 | 100% | yes | verified in audit | - |
| Local web viewer (`serve`) | 🟡 | 50% | yes (test_web, 4 tests) | waterfall per request, JSON and Markdown links, HTML escaped, verified HTTP 200 in audit | read-only; no file upload, no login, no charts beyond waterfall |
| pcap converter (via TShark) | 🟢 | 90% | yes (needs TShark) | DNS retransmission (T1), Go retry chaining (T3), reuse (C1), TTFB vs transfer (T2), frame refs | TLS from wire, TCP DNS, IPv6 lightly; only TShark 4.2.2 verified |
| curl `%{json}` converter | 🟢 | 100% | yes | reuse via `num_connects` | - |
| HAR converter (mitmproxy) | 🟢 | 100% | yes | `dns+tcp` composite, `app = wait - connect` (M1) | - |
| HAR converter (browser) | ⚪ | 70% | partly (spec-layout unit test) | spec layout implemented | never checked on a real Chrome/Firefox HAR |
| k6 converter | 🟢 | 100% | yes | `blocked` → `dns+wait` (K1) | - |
| blackbox_exporter converter | 🟢 | 90% | yes | per-phase from `/probe` output | probes have no request id, so shown beside pcap requests, not joined |
| Capture lab (record new evidence) | 🔵 | 80% | not re-run in audit | network namespace, lab DNS/HTTP servers, tcpdump | Linux + root only; test tool, not a product feature |
| REA client + evidence script | 🟢 | 100% | re-run in audit (3 live calls) | `tools/rea_mcp.py`, `tools/rea_evidence.sh` | needs `npm ci` (node_modules not stored) |
| Upstream comparison generator | 🟢 | 100% | yes | `tools/compare_upstream.py` | - |
| Zeek importer (Zeek 9.0.2 TSV/JSON logs) | 🟢 | 90% | yes (23 tests in test_zeek.py; demo section 3b) | conn/dns/http logs; DNS retry chaining (Z1, Z2); empty-answer reply time from conn.log (Z3); optional site policy for X-Request-ID and reply times | default Zeek logs have no TCP handshake end or response time, so those stay `unknown` (Z4); only Zeek 9.0.2 verified |
| OpenTelemetry importer | 🔴 | 0% | - | - | spans → phases |
| Live capture / agent | 🔴 | 0% | - | - | always-on collection |
| TLS phase from the wire | 🔴 | 0% | - | TLS only from tool timings | handshake timing from pcap |
| Windows launcher / installer | 🔴 | 0% | - | runs via `py -m nir` (expected, unverified) | `.ps1`/`.bat` launcher, `.exe` |
| Auth, multi-user, alerting | 🔴 | 0% | - | - | needed for team use |

**Broken (found in this audit):** when a claim or event contains non-ASCII text (for example Arabic) and Python is not in UTF-8 mode, `nir report --out` and redirected `timeline` output crash with `UnicodeEncodeError`. I reproduced it on Linux with `LC_ALL=C` (traceback at `fh.write(md)` in `nir/cli.py`). The bug is still present at `c164f92` (`open(args.out, "w")` without an encoding, lines 87 and 137). On Windows, Python 3.13's default file encoding is the system ANSI code page, so the same crash is likely there (not run on Windows). **Workaround verified:** set `PYTHONUTF8=1` (in PowerShell: `$env:PYTHONUTF8 = "1"`), and the same command succeeded and wrote the Arabic text correctly. Fix: pass `encoding="utf-8"` in `nir/cli.py` lines 87 and 137 and reconfigure stdout.

### العربي (مصري)

**المرحلة الحالية:** آخر مرحلة الـ MVP (يعني أقل نسخة شغالة تثبت الفكرة) / نموذج أولي شغّال (prototype، قبل الـ alpha). محرّك التحليل كامل ومتختبر كويس في حدود الـ MVP. بس مفيش installer (برنامج تثبيت)، مفيش تسجيل مباشر من الشبكة (live capture)، مفيش تسجيل دخول، وعمره ما اتشغّل على Windows (اتشغّل على Linux بس، بـ Python 3.13 في المراجعة دي).

**جاهز للاستخدام الفعلي (production)؟** **لأ.** الأسباب: بيشتغل offline بس، يوزر واحد، مفيش packaging، فيه bug في الحروف غير الإنجليزية لقيته في المراجعة دي، Windows ما اتجربش، والـ parsers (الأجزاء اللي بتقرا الملفات) اتجربت على traffic من معمل مش من شبكة شركة حقيقية.

#### نسبة الإنجاز واتحسبت إزاي

فيه رقمين مختلفين، وما ينفعش نخلطهم:

**أ. الـ MVP الأصلي** (المطلوب: استيراد الأدلة، بناء timeline لكل request، تقرير عن تأخير DNS/TCP/app مع مصدر لكل رقم، التعامل مع التكرار والترتيب الغلط والأدلة الناقصة، فصل الادعاءات، demo و tests، واستخدام REA لدراسة الأدوات التانية): **حوالي 90%.** كل متطلب متنفّذ وعليه test ناجح. الـ 10% الباقيين: تفسير "branch = فرع شبكة" لسه إنت ما أكدتوش، التشغيل على Windows ما اتأكدش، والـ bug بتاع الحروف.

**ب. المنتج الكامل اللي في الخيال** (حاجة فريق يقدر ينزّلها ويشتغل بيها): **حوالي 46% (تقدير).** الحساب بالأوزان في الجدول اللي فوق: محرك التحليل 25% من الوزن ومخلص 95%، الـ importers (اللي بتقرا أنواع الملفات) 20% ومخلصين 62% (6 مصادر من حوالي 9، آخرهم Zeek)، تجميع البيانات المباشر 15% ومخلص 5%، الواجهة 15% ومخلصة 35%، التغليف والأنظمة 10% ومخلص 25%، مميزات الشركات (تسجيل دخول، أكتر من يوزر، API، تنبيهات) 15% ومخلصة 5%. المجموع ≈ 46%. الأوزان دي رأيي أنا في أهمية كل جزء، يعني افتراضات.

#### الأعداد

من الجدول (26 سطر): **20 ميزة متنفّذة**. منهم **16 شغالين كامل ومتأكد منهم**، و**4 شغالين جزئياً**. **6 ناقصين**. **حاجة واحدة بايظة** (الحروف غير الإنجليزية على أنظمة مش UTF-8). **ما اتجربش:** التشغيل على Windows، ملفات HAR من المتصفح، نسخ TShark غير 4.2.2، captures من شبكات حقيقية. **تجريبي/محاكاة:** ملف الحادثة التجريبي (fixture) مكتوب بالإيد؛ والـ captures "الحقيقية" فيها traffic حقيقي من أدوات حقيقية بس جوه معمل معزول على loopback، مش شبكة شركة.

#### جدول المميزات

الجدول اللي فوق بالإنجليزي هو نفسه؛ معاني العلامات: 🟢 متنفّذ ومتأكد منه، 🟡 جزئي، 🔴 ناقص أو بايظ، 🔵 تجريبي أو محاكاة، ⚪ ما اتأكدش. أهم السطور بالعربي:
- **الـ schema والـ importer وقاعدة البيانات والـ timeline والـ summary**: 🟢 كاملين ومتختبرين.
- **التقرير `report`**: 🟡 شغال، بس بيقع لو فيه كلام عربي والنظام مش UTF-8.
- **صفحة الويب المحلية `serve`**: 🟡 بتعرض النتايج بس، ما ينفعش ترفع منها ملفات، ومفيهاش تسجيل دخول.
- **قراءة pcap عن طريق TShark**: 🟢 بس محتاج TShark متسطّب، واتجرب على نسخة 4.2.2 بس.
- **HAR من المتصفح**: ⚪ مكتوب بس عمره ما اتجرب على ملف حقيقي من Chrome أو Firefox.
- **Zeek importer**: 🟢 اتضاف النهارده، وعليه 23 test. ملفات Zeek العادية ما فيهاش نهاية الـ TCP handshake ولا وقت الرد، فالمراحل دي بتفضل `unknown` إلا لو استخدمت الـ site policy الاختياري بتاعنا.
- **OpenTelemetry والتسجيل المباشر و TLS من الشبكة و installer لـ Windows وتسجيل الدخول**: 🔴 مش موجودين.

**الحاجة البايظة (لقيتها في المراجعة):** لو فيه claim أو event فيه حروف مش إنجليزي (زي العربي) والـ Python مش شغال بوضع UTF-8، الأمر `nir report --out` وكمان `timeline` لما تحوّل مخرجاته لملف بيقعوا بـ `UnicodeEncodeError`. أنا عملتها تاني على Linux بـ `LC_ALL=C` (الخطأ في `nir/cli.py`، ولسه موجود في آخر نسخة). على Windows، Python 3.13 بيكتب الملفات افتراضياً بالـ code page بتاعة النظام، فغالباً نفس المشكلة هتحصل (ما جربتهاش على Windows). **الحل المؤقت اللي جربته ونجح:** اكتب `$env:PYTHONUTF8 = "1"` في PowerShell قبل الأوامر، ونفس الأمر اشتغل وكتب العربي صح. الحل النهائي: إضافة `encoding="utf-8"` في `nir/cli.py` سطر 87 و137.

---

## 3. Everything that has been built

### English

Each feature below lists: purpose, how it works internally, files, inputs/outputs, an example, limits and test status. Line counts at `c164f92`: the `nir/` package is 2,335 lines of Python; tests are 1,096 lines; tools and lab add about 1,000 more.

**3.1 Event schema and validation** (`nir/schema.py`, 108 lines; spec in `docs/SCHEMA.md`)
- *What/why:* one simple, strict format so that evidence from any tool can be compared. Strictness catches typos (`requestid`) instead of silently ignoring them.
- *How:* each JSON line must have `ts` (with timezone), `branch`, `service`, `phase` (dns/tcp/tls/app/transfer), `edge` (start/end/skipped); optional `event_id`, `request_id`, `conn_id`, `host`, `detail`, `observer`, `correlation`. Timestamps are parsed to integer microseconds UTC. A "dedupe key" is built from `event_id` or from normalised content.
- *Engineering decision:* timestamps without a timezone are **rejected**, never guessed; guessing a timezone silently shifts evidence by hours.
- *Example input line:* `{"event_id":"ct-004","ts":"2026-12-10T09:01:00.018Z","branch":"branch-north","service":"payments-api","request_id":"req-002","phase":"dns","edge":"end"}`
- *Tested:* yes (`test_bad_lines_rejected_with_reason`, and in this audit a no-timezone line was rejected with `has no timezone; refusing to guess`).

**3.2 Importer** (`nir/importer.py`, 105 lines; `nir/store.py`, 73 lines)
- *What:* reads JSONL files into SQLite. *Why:* keep raw evidence, never lose a line silently.
- *How:* computes the file's SHA-256 (skips a file already imported); for each line: skip blanks and `#` comments, parse JSON, validate, look up the dedupe key (duplicate → `duplicates` table pointing at the kept row), count lines whose timestamp is earlier than the previous line's (out of order), insert into `events` or `claims`, record rejects with reasons.
- *Output example (audit run):* `client_trace.jsonl: 5 events, 0 claims, 1 duplicates ignored, 1 out of order, 0 rejected`. Re-import: `already imported (same sha256), skipped`. Exit code is 1 if any line was rejected (useful in scripts).
- *Tables:* `sources`, `events`, `duplicates`, `rejects`, `claims`.
- *Tested:* yes, plus a 120,000-event performance run in this audit (§9).

**3.3 Correlation and measurement engine** (`nir/timeline.py`, 464 lines, the heart of the system)
- *What:* groups events into requests and measures each phase. *Why:* this is where honesty rules live.
- *Join rules, most reliable first:* (1) same `request_id`; (2) a `conn_id` bound to exactly one request; (3) a `conn_id` shared by several requests → **not joined**, listed as ambiguous; (4) no id → not joined, nearby requests shown as hints only. Time proximity never joins.
- *Measurement per request, phase and observer:* exactly one start and one end → `observed` (duration = end − start); only `skipped` → not performed; missing edge → `unknown`; conflicting edges → `ambiguous`.
- *Multi-source:* each observer (e.g. `curl`, `pcap:capture.pcap`) is measured separately. The pcap value leads; if two observers differ by more than max(5 ms, 10%) the cell gets `!`; observed-vs-skipped becomes `ambiguous`. A clock offset between sources is estimated and reported.
- *Finding:* the first phase (in order dns → tcp → tls → app → transfer) over its threshold is "where the delay starts". Defaults: dns 100 ms, tcp 100 ms, tls 200 ms, app 1000 ms, transfer 1000 ms; change with `--threshold app=200`.
- *Claims:* each claim's `asserted_phase` is checked against observed durations: "consistent", "NOT supported", or "cannot evaluate", always followed by "Timing consistency does not establish cause."
- *Algorithms:* hash-based grouping, sorting by timestamp, simple percentile computation for `summary`. No machine learning.
- *Tested:* yes, most of the 77 tests touch this.

**3.4 Output: timeline, report, summary** (`nir/report.py`, 224 lines; `nir/cli.py`, 135 lines)
- `timeline` prints a table (one row per request) and per-request event lists with `file:line`; `--format json` gives the same data for scripts.
- `report --out file.md` writes a Markdown incident report (sections: where the delay started, durations table, observed vs claimed, ambiguities, data quality).
- `summary` prints per-phase counts and median/p95/max. Audit example on the upstream comparison set: `dns observed 7, slow 4, median 801.1 ms, p95 1002.0 ms`.

**3.5 Local web viewer** (`nir/web.py`, 243 lines)
- *What:* `nir serve` starts a web server on `http://127.0.0.1:8765/` using only Python's built-in `http.server`, no internet assets. Pick a branch/service/time window and see timelines with waterfall bars. Endpoints: `/`, `/api/timeline?...` (JSON), `/report.md?...`, `/healthz`.
- *Security:* listens on 127.0.0.1 only (not reachable from other computers), escapes all HTML (tested), bad input returns 400 instead of crashing (tested).
- *Limits:* read-only (you still import with the CLI), no login, single-threaded.
- *Verified in audit:* started it, got HTTP 200 and the page HTML.

**3.6 Converters ("adapters")** (`nir/adapters/`)

| Converter | File | Input | Key behaviour (and why) | Tested |
|---|---|---|---|---|
| pcap | `pcap.py` (275 lines) | `.pcap` file; runs `tshark -T json` as a separate process | DNS starts at the first query; retransmissions are duplicates (T1); unanswered query + new-id retry are chained (T3); reused connection → TCP `skipped` (C1); app = request → first response byte, transfer separate (T2); conflicting X-Request-ID → not picked (C2); every event cites frame numbers and the capture's SHA-256 | yes, 7 + 4 tests, need TShark |
| curl | `curl.py` (86) | output of `curl -w '%{json}'` plus a start time | converts cumulative timings to phase edges; `num_connects=0` → skipped (C1) | yes |
| HAR | `har.py` (129) | `.har` | mitmproxy: `connect` → `dns+tcp`, `app = wait − connect` (M1); others: HAR 1.2 sequential layout; `-1` → skipped | yes (mitmproxy); browser ⚪ |
| k6 | `k6.py` (108) | `k6 run --out json=...` | `blocked` → composite `dns+wait` (K1) | yes |
| blackbox | `blackbox.py` (65) | blackbox_exporter `/probe` text | `probe_http_duration_seconds{phase=...}` → phases | yes |
| zeek | `zeek.py` (283) | a folder with Zeek `conn.log`, `dns.log`, `http.log` (TSV or JSON) | same-id retransmission row = duplicate (Z1); new-id retry chained (Z2); empty-answer reply time from conn.log (Z3); TCP end and app end stay `unknown` with default logs (Z4); conn.log duration never used as request time (Z5); optional site policy `lab/zeek/nir-request-id.zeek` adds X-Request-ID and reply times | yes, 23 tests |

*Engineering decision (licensing):* TShark is GPL-2.0. `nir` does not link to it; it runs `tshark` as an external program and parses its JSON, so `nir` can stay MIT-licensed.

**3.7 Capture lab** (`lab/`): scripts that create an isolated Linux network namespace with a deliberately slow DNS server (`lab/dns_server.py`: 800 ms delay, drops the first query for `drop-first.*`) and a slow HTTP server (`lab/http_server.py`: 1500 ms app delay, a ~40 ms body stall), then run curl, k6, blackbox_exporter and mitmproxy against them while tcpdump records. This produced the "real" evidence in `evidence/`. Needs Linux and root; not re-run in this audit.

**3.8 REA tooling** (`tools/rea_mcp.py`, 90 lines; `tools/rea_evidence.sh`; `.mcp.json`): a minimal MCP client that launches the REA server and saves raw JSON-RPC transcripts. Details in [REA_ANALYSIS_REPORT.md](REA_ANALYSIS_REPORT.md).

**3.9 Upstream comparison** (`tools/compare_upstream.py`, 190 lines): builds `examples/upstream-comparison.md`, the side-by-side table of curl, k6, blackbox_exporter, TShark and nir on the same scenario.

### العربي (مصري)

كل ميزة تحت فيها: بتعمل إيه، ليه موجودة، بتشتغل إزاي من جوه، ملفاتها فين، بتاخد إيه وبتطلّع إيه، مثال، وحدودها. الكود نفسه (`nir/`) حوالي 2,335 سطر Python، والـ tests حوالي 1,096 سطر.

**3.1 الـ schema والتحقق** (`nir/schema.py`): صيغة واحدة بسيطة وصارمة عشان أدلة أي أداة تتقارن ببعض. الصرامة دي بتمسك الأخطاء الإملائية (زي `requestid` بدل `request_id`) بدل ما تتجاهلها. كل سطر JSON لازم يكون فيه `ts` (الوقت ومعاه المنطقة الزمنية timezone)، و`branch` (الفرع)، و`service` (الخدمة)، و`phase` (المرحلة)، و`edge` (بداية start أو نهاية end أو اتشالت skipped). **قرار هندسي:** الوقت اللي من غير timezone **بيترفض** ومش بيتخمّن، لأن التخمين ممكن يزحزح الأدلة ساعات من غير ما حد ياخد باله. اتأكدت في المراجعة: سطر من غير timezone اترفض برسالة `has no timezone; refusing to guess`.

**3.2 الـ importer** (`nir/importer.py` و `nir/store.py`): بيقرا ملفات JSONL ويحطها في SQLite. بيحسب الـ SHA-256 (بصمة رقمية للملف) عشان لو استوردت نفس الملف تاني ما يتكررش. لكل سطر: يتأكد إنه سليم، يشوف هل هو مكرر (لو آه يحطه في جدول `duplicates` ويشاور على الأصلي)، يعدّ السطور اللي جت بترتيب زمني غلط، ويسجل السطور المرفوضة مع السبب. مثال من المراجعة: `client_trace.jsonl: 5 events, 0 claims, 1 duplicates ignored, 1 out of order, 0 rejected`. ولو فيه سطر اترفض الأمر بيرجع exit code = 1 (مفيد لو بتستخدمه في script).

**3.3 محرك الربط والقياس** (`nir/timeline.py`، قلب البرنامج): بيجمّع الـ events في requests ويقيس كل مرحلة. **قواعد الربط (join):** (1) نفس `request_id`؛ (2) `conn_id` (رقم الاتصال) مربوط بـ request واحد بس؛ (3) `conn_id` مشترك بين أكتر من request → **ما بيتربطش** وبيتكتب تحت "ambiguous" (ملتبس)؛ (4) مفيش أي رقم → ما بيتربطش، وبيقترح requests قريبة كتلميح للإنسان بس. القرب في الوقت عمره ما بيربط حاجة. **القياس:** start واحد و end واحد → `observed` (المدة = النهاية − البداية)؛ `skipped` بس → المرحلة ما حصلتش؛ حتة ناقصة → `unknown`؛ حاجات متعارضة → `ambiguous`. **أكتر من مصدر:** كل مصدر (زي curl أو pcap) بيتقاس لوحده؛ لو اختلفوا أكتر من 5 ms أو 10% بيظهر `!`. **النتيجة:** أول مرحلة عدّت الحد (threshold) هي "مكان بداية التأخير". الحدود الافتراضية: DNS 100 ms، TCP 100 ms، TLS 200 ms، app 1000 ms، transfer 1000 ms، وتقدر تغيرها بـ `--threshold app=200`. **الادعاءات:** كل claim بيتراجع: "consistent" (متسق)، "NOT supported" (مش مدعوم)، أو "cannot evaluate" (مش قادر أحكم)، ودايماً بعدها جملة إن التوافق في الوقت مش إثبات للسبب. الخوارزميات بسيطة: تجميع بالـ hash، ترتيب بالوقت، وحساب percentiles. مفيش machine learning.

**3.4 المخرجات** (`nir/report.py`، `nir/cli.py`): `timeline` بيطبع جدول (سطر لكل request) وتحته كل event ومصدره `file:line`، و`--format json` بيطلّع نفس الكلام JSON للبرامج. `report --out file.md` بيكتب تقرير Markdown. `summary` بيطبع إحصائيات لكل مرحلة.

**3.5 صفحة الويب المحلية** (`nir/web.py`): `nir serve` بيشغّل سيرفر ويب على `http://127.0.0.1:8765/` باستخدام مكتبة Python المدمجة بس، من غير إنترنت. بتختار الفرع والخدمة والوقت وتشوف الـ timelines كأعمدة waterfall (شلال). **الأمان:** شغال على 127.0.0.1 بس (يعني جهازك إنت بس يقدر يفتحه)، وبيعمل escape لكل الـ HTML (متختبر)، والمدخلات الغلط بترجع خطأ 400 بدل ما البرنامج يقع (متختبر). **الحدود:** للعرض بس، ما ينفعش ترفع منها ملفات، ومفيش تسجيل دخول. **في المراجعة:** شغلته ورجع HTTP 200.

**3.6 المحوّلات (converters / adapters)**: كل واحد بيحوّل مخرجات أداة لصيغة `nir`:
- **pcap**: بيشغّل `tshark` كبرنامج منفصل ويقرا الـ JSON بتاعه. بيبدأ الـ DNS من أول query؛ إعادة الإرسال بتتحسب تكرار (T1)؛ الـ query اللي ما اتردش عليها مع المحاولة الجديدة بـ id جديد بيتربطوا (T3)؛ الاتصال المعاد استخدامه TCP بتاعه `skipped` (C1)؛ الـ app لحد أول byte والـ transfer لوحده (T2). **قرار ترخيص:** TShark رخصته GPL، فـ `nir` ما بيدمجهوش جواه، بيشغّله كبرنامج خارجي، وبكده `nir` يفضل رخصته MIT.
- **curl**: بيقرا `curl -w '%{json}'`.
- **HAR**: لملفات mitmproxy بيعمل `dns+tcp` لأن الملف ما بيفصلش بينهم (M1). ملفات المتصفح ⚪ ما اتجربتش.
- **k6**: الـ `blocked` بيبقى `dns+wait` (K1).
- **blackbox**: بيقرا مخرجات `/probe`.
- **zeek** (جديد): بيقرا فولدر فيه ملفات Zeek (`conn.log` و`dns.log` و`http.log`). Zeek ده برنامج بيراقب الشبكة على طول وبيكتب سطر ملخص لكل اتصال. المحوّل بيصلّح 5 حاجات لقيناهم بـ REA (Z1 لـ Z5): مثلاً إعادة إرسال الـ DNS بتظهر في Zeek كأنها query فاشلة، فـ nir بيحسبها تكرار. وملفات Zeek العادية ما فيهاش وقت رد السيرفر، فـ nir بيقول `unknown` بدل ما يخمّن، إلا لو شغلت Zeek بالـ policy الاختياري بتاعنا اللي بيضيف رقم الـ request ووقت الرد.

**3.7 المعمل (lab)**: scripts بتعمل شبكة معزولة على Linux فيها سيرفر DNS بطيء بقصد (800 ms، وبيرمي أول query) وسيرفر HTTP بطيء (1500 ms)، وتشغّل curl و k6 و blackbox_exporter و mitmproxy عليهم وtcpdump بيسجل. ده اللي طلّع الأدلة "الحقيقية" في `evidence/`. محتاج Linux وصلاحيات root، وما اتشغّلش تاني في المراجعة.

**3.8 أدوات REA** و **3.9 جدول المقارنة**: شرحهم في [REA_ANALYSIS_REPORT.md](REA_ANALYSIS_REPORT.md) و [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md).

---

## 4. How the application works internally

### English

**Frontend / UI:** a command-line interface (`python -m nir ...`) plus a minimal read-only web page served locally. There is no desktop GUI app.
**Backend:** plain Python 3.10+ standard library. No third-party Python packages at all (`dependencies = []` in `pyproject.toml`).
**Database:** one SQLite file (default `incidents.db`; the demo uses `demo.db`). Five tables: `sources`, `events`, `duplicates`, `rejects`, `claims`.
**APIs:** CLI commands; HTTP `GET /api/timeline` returns JSON (local only).
**Processing engines:** `timeline.py` (correlation + measurement); converters; TShark as an external engine for pcaps.
**Networking components:** `nir` itself sends no network traffic except the local viewer. It only reads files.
**Security mechanisms:** localhost-only server, HTML escaping, strict input validation, no shell execution with user input (TShark is called with an argument list, not a shell string), SHA-256 of evidence files.
**Background services:** none. Nothing runs unless you run it.
**Error handling:** bad lines are rejected with reasons and never stop the import; missing TShark gives a clear error (`tshark not found; install Wireshark's tshark 4.x or set NIR_TSHARK`); bad web input returns HTTP 400.
**Performance:** indexed SQLite queries; measured in this audit (on `ef44098`; the Zeek change did not touch the importer or engine hot paths) at 120,000 events: import 3.2 s, timeline 1.5 s, summary 1.3 s, DB size 58 MB (4-core Linux container).

```mermaid
flowchart LR
  subgraph Evidence["Evidence you already have"]
    P[pcap file]
    C[curl -w json]
    H[HAR file]
    K[k6 JSON]
    B[blackbox /probe]
    Z[Zeek conn/dns/http logs]
    J[nir JSONL + claims]
  end
  T[(TShark, external process)]
  P --> T --> AP[adapters/pcap.py]
  C --> AC[adapters/curl.py]
  H --> AH[adapters/har.py]
  K --> AK[adapters/k6.py]
  B --> AB[adapters/blackbox.py]
  Z --> AZ[adapters/zeek.py]
  AP & AC & AH & AK & AB & AZ --> JL[schema v1.1 JSONL files]
  J --> JL
  JL --> IMP[importer.py: validate, dedupe, SHA-256]
  IMP --> DB[(SQLite: events, claims, duplicates, rejects, sources)]
  DB --> TL[timeline.py: join, measure per source, findings, claim checks]
  TL --> R1[timeline text / JSON]
  TL --> R2[report.md]
  TL --> R3[summary stats]
  TL --> W[web.py on 127.0.0.1:8765]
```

**Walk-through of one real operation** (the k6 + pcap case from the demo):
1. You run `python -m nir convert k6 evidence/compare/k6-out.json --branch cmp --service lab-web --out k6.jsonl`. `cli.py` calls `adapters/k6.py`, which reads each k6 metric point, groups them by k6's `request_id` tag, and writes edges. Because k6's `looking_up` is always 0 (finding K1), its `blocked` time becomes a `dns+wait` start/end pair.
2. You run `convert pcap evidence/compare/compare.pcap ...`. `adapters/pcap.py` starts `tshark -n -2 -r compare.pcap -Y "dns || tcp" -T json`, reads the packets, finds DNS queries and answers (chaining the lost query and its new-id retry, T3), SYNs, HTTP requests and response bytes, and writes edges whose `detail` names frame numbers. The DNS lookup is joined to the k6 request by name and order only when unambiguous, marked `~`.
3. You run `import`. Each file is hashed; each line is validated and stored with its raw text.
4. You run `timeline --branch cmp --service lab-web`. `timeline.py` loads events for that scope, groups by `request_id`, measures each phase separately for the `k6` observer and the `pcap` observer, compares them, and picks the first slow phase. Result for k6-001: DNS 801 ms from the pcap, inside k6's `dns+wait` 802 ms (agrees), "delay starts in DNS resolution".
5. `report.py` formats the result with `file:line` evidence for every number.

### العربي (مصري)

**الواجهة (frontend):** سطر أوامر (`python -m nir ...`) وصفحة ويب بسيطة للعرض بس شغالة على جهازك. مفيش برنامج بشاشة (desktop GUI).
**الخلفية (backend):** Python 3.10 أو أحدث، بالمكتبات المدمجة بس. مفيش أي مكتبة خارجية خالص.
**قاعدة البيانات:** ملف SQLite واحد (اسمه الافتراضي `incidents.db`). SQLite دي قاعدة بيانات كاملة جوه ملف واحد، مش محتاجة سيرفر. فيها 5 جداول.
**الـ APIs:** أوامر الـ CLI، و`GET /api/timeline` بيرجّع JSON (على جهازك بس).
**محركات المعالجة:** `timeline.py` (الربط والقياس)، والـ converters، وTShark كمحرك خارجي للـ pcap.
**الشبكة:** `nir` نفسه ما بيبعتش أي حاجة على الشبكة غير صفحة العرض المحلية. هو بيقرا ملفات بس.
**الأمان:** السيرفر على localhost بس، escape للـ HTML، تحقق صارم من المدخلات، TShark بيتنادى بقائمة arguments مش أمر shell (ده بيمنع إن حد يحقن أوامر)، وبصمة SHA-256 لكل ملف أدلة.
**خدمات في الخلفية:** مفيش. مفيش حاجة شغالة إلا لو إنت شغلتها.
**التعامل مع الأخطاء:** السطر الغلط بيترفض مع السبب ومش بيوقف الاستيراد؛ لو TShark مش موجود بيقولك بوضوح؛ والمدخلات الغلط في الويب بترجع 400.
**الأداء:** اتقاس في المراجعة على 120,000 event: الاستيراد 3.2 ثانية، الـ timeline 1.5 ثانية، الـ summary 1.3 ثانية، وحجم قاعدة البيانات 58 MB.

الرسمة (diagram) اللي فوق بتوضح: الأدلة اللي عندك (pcap، curl، HAR، k6، blackbox، Zeek، أو ملفات JSONL) → كل نوع ليه converter بيحوّله لصيغة موحدة → الـ importer بيتحقق ويشيل التكرار → SQLite → محرك الـ timeline → المخرجات (جدول، تقرير، إحصائيات، صفحة ويب).

**مثال كامل خطوة بخطوة** (حالة k6 مع pcap):
1. بتشغّل `convert k6`. البرنامج بيقرا كل نقطة قياس من k6، يجمّعهم بالـ `request_id`، ولأن `looking_up` في k6 دايماً صفر (K1)، الوقت اللي في `blocked` بيتحط كـ `dns+wait`.
2. بتشغّل `convert pcap`. البرنامج بيشغّل `tshark` في الخلفية، يقرا الباكتات، يلاقي أسئلة الـ DNS وإجاباتها (ويربط السؤال اللي ضاع بالمحاولة الجديدة، T3)، وباكتات SYN، وطلبات HTTP، ويكتب كل حاجة ومعاها رقم الـ frame.
3. بتشغّل `import`. كل ملف بيتعمله بصمة، وكل سطر بيتخزن بنصه الأصلي.
4. بتشغّل `timeline`. البرنامج بيجمّع حسب الـ request، ويقيس كل مرحلة مرة من k6 ومرة من الـ pcap، ويقارن، ويختار أول مرحلة بطيئة. النتيجة لـ k6-001: الـ DNS أخد 801 ms حسب الـ pcap، وده جوه الـ 802 ms اللي k6 سماها `dns+wait` (متفقين)، و"التأخير بدأ في الـ DNS".
5. `report.py` بيكتب النتيجة ومعاها مصدر كل رقم.

---

## 5. REA report (summary)

### English

The full report with the evidence table is in [REA_ANALYSIS_REPORT.md](REA_ANALYSIS_REPORT.md). Short, honest version:

- **Installed?** Yes. `rea-agents` **7.1.0** (MIT, `github.com/morluto/rea`) is pinned in `tools/rea/package.json` and `package-lock.json`. The installed files (`node_modules`) are not stored in the project folder; `(cd tools/rea && npm ci)` installs them. During this audit I ran `npm ci` in a scratch copy and it installed 7.1.0 successfully.
- **Connected to the Claude session?** **No, not as a connector.** Neither the build sessions nor this audit session had REA tools inside Claude itself (I checked tool search in this audit; nothing). REA was reached through a small custom MCP client, `tools/rea_mcp.py`, that starts the REA server as a local process and talks to it over stdin/stdout.
- **Actually used?** **Yes.** 19 recorded calls on 7.1.0 (`evidence/rea-7.1.0/00`–`18`, calls 13–18 added with the Zeek work) plus 6 earlier calls on 7.0.0, so 25 recorded calls in total. Every transcript contains the server's own `serverInfo` (`rea 7.1.0` or `7.0.0`) and REA evidence ids. In this audit I made **3 new live calls**: `tools/list` (285 tools, server 7.1.0), `inspect_pcap_client` (TShark 4.2.2 identity `verified`), and `inspect_packet_capture` on the lab DNS traffic, which again returned `dns.time = 1.001870000` for the retransmitted query, matching finding T1.
- **Tools used:** `search_guidance`, `inspect_pcap_client`, `inspect_pcap_capture`, `inspect_packet_capture`, `inspect_web_network_capture`, `capture_process_scenario`, `inspect_go_binary`, `inspect_elf_dependencies`.
- **What it analysed:** curl 8.5.0 and TShark 4.2.2 (via packet captures), mitmproxy 12.3.1 (via its HAR output), k6 v2.4.0 and blackbox_exporter 0.30.0 (via a recorded run and binary identity), and Zeek 9.0.2 (run under REA over the lab captures, plus its ELF dependencies).
- **What it found:** 12 findings (T1, C1, C2, T2/C3, M1, K1, T3, Z1–Z5). Each one changed the code and is pinned by a test.
- **What REA did NOT do:** it wrote no code. All code was written by Claude. REA did not decompile or disassemble anything in depth: `inspect_go_binary` and `inspect_elf_dependencies` gave build identity and linked libraries only. The explanation of *why* k6 hides DNS came from reading k6 source code (non-REA), and mitmproxy's from reading its source (non-REA).
- **What remains to do with REA:** verify a real browser HAR; analyse TLS handshakes with a key log; use REA's runtime tools (for example Frida) to confirm k6's DNS path while it runs, instead of relying on source reading; check Windows DNS client retry behaviour.

### العربي (مصري)

التقرير الكامل في [REA_ANALYSIS_REPORT.md](REA_ANALYSIS_REPORT.md). النسخة المختصرة والصريحة:

- **REA اتسطّب؟** آه. `rea-agents` نسخة **7.1.0** (رخصتها MIT) متثبتة بالظبط في `tools/rea/package.json`. ملفات التثبيت نفسها (`node_modules`) مش محفوظة في فولدر المشروع؛ بتتسطب بالأمر `npm ci` جوه `tools/rea`. في المراجعة دي شغلت `npm ci` في نسخة تجريبية واتسطب 7.1.0 بنجاح.
- **REA كان متوصّل بـ Claude؟** **لأ، مش كـ connector.** لا الجلسات اللي بنت المشروع ولا جلسة المراجعة دي كان فيها أدوات REA جوه Claude نفسه (دوّرت ومالقيتش). اتوصلنا لـ REA عن طريق برنامج صغير اسمه `tools/rea_mcp.py` (MCP client)، بيشغّل سيرفر REA على الجهاز ويكلمه.
- **اتستخدم فعلاً؟** **آه.** فيه 19 نداء متسجلين على 7.1.0 (من 00 لـ 18، والـ 6 الأخيرين اتعملوا مع شغل Zeek)، و6 نداءات قبلهم على 7.0.0، يعني 25 نداء متسجلين. كل ملف فيه رد السيرفر نفسه ورقم الـ evidence من REA. وفي المراجعة دي عملت **3 نداءات جديدة حية**، ورجّعوا نفس النتايج (مثلاً `dns.time = 1.001870000` بتاعة T1).
- **REA لقى إيه؟** 12 نتيجة (T1، C1، C2، T2/C3، M1، K1، T3، و Z1 لـ Z5 بتوع Zeek)، كل واحدة غيّرت الكود وعليها test.
- **REA ما عملش إيه؟** **ما كتبش أي كود.** الكود كله Claude اللي كتبه. وREA ما عملش تفكيك عميق للبرامج (decompile): جاب هوية البرامج والمكتبات اللي بتستخدمها بس. تفسير *ليه* k6 بيخبّي الـ DNS جه من قراءة كود k6 المفتوح (مش REA)، ونفس الكلام لـ mitmproxy.
- **باقي إيه في REA؟** نتأكد من ملف HAR حقيقي من متصفح؛ نحلل TLS؛ نستخدم أدوات REA وقت التشغيل (زي Frida) عشان نتأكد من مسار الـ DNS في k6 وهو شغال بدل ما نعتمد على قراءة الكود؛ ونشوف سلوك الـ DNS في Windows.

---

## 6. Open-source projects and competitors (summary)

### English

Full matrix, links and licenses: [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md). **Code reused from other projects: none.** `nir` uses only the Python standard library and SQLite (public domain). It calls TShark (GPL-2.0) as an external program for pcaps. Upstream tools that were actually **run** in the lab: curl 8.5.0, TShark 4.2.2, mitmproxy 12.3.1, k6 v2.4.0, blackbox_exporter 0.30.0, Zeek 9.0.2. Tools only **read about**: Jaeger, OpenTelemetry Collector, Grafana Tempo, Pixie, Arkime, ntopng, Elastic Packetbeat, httpstat, httptap, Kentik.

Honest summary: `nir` is better at one narrow job (reconciling several sources for one incident, with traceability and without guessing). Every serious competitor is better at its own job (capture, monitoring, load testing, deep protocol decoding, dashboards) and is far more mature.

### العربي (مصري)

الجدول الكامل والروابط والرخص في [COMPETITOR_COMPARISON.md](COMPETITOR_COMPARISON.md). **مفيش أي كود منقول من مشاريع تانية.** `nir` بيستخدم مكتبات Python المدمجة و SQLite بس، وبيشغّل TShark كبرنامج خارجي. الأدوات اللي **اتشغلت فعلاً** في المعمل: curl و TShark و mitmproxy و k6 و blackbox_exporter و Zeek. والأدوات اللي **اتقرا عنها بس**: Jaeger و OpenTelemetry و Tempo و Pixie و Arkime و ntopng و Packetbeat و httpstat و httptap و Kentik.

الخلاصة بصراحة: `nir` أحسن في شغلانة واحدة ضيقة (التوفيق بين أكتر من مصدر لحادثة واحدة، مع مصدر لكل رقم ومن غير تخمين). كل منافس جامد أحسن منه في شغلته الأساسية (التسجيل، المراقبة، الـ load testing، فك البروتوكولات، الـ dashboards) وأنضج منه بكتير.

---

## 7. Install and run (summary)

### English

Step-by-step instructions with expected output: [BEGINNER_GUIDE_EN.md](BEGINNER_GUIDE_EN.md).

**What I could see on your Windows PC** (folder names only; I could not open them or run commands there): `AppData\Local\Programs\Python` exists (Python is probably installed; version unknown), `C:\Program Files\Wireshark` exists (TShark usually comes with it), plus `Npcap`, `Git`, `nodejs`, `WSL`, and `Suricata`. No copy of this project is on your PC yet.

**Shortest way to start (PowerShell):**
```powershell
cd $HOME\Documents\network-incident-recorder
$env:PYTHONUTF8 = "1"
py -m nir --db demo.db import fixtures\incident-2026-12-10\claims.jsonl fixtures\incident-2026-12-10\client_trace.jsonl fixtures\incident-2026-12-10\proxy.jsonl fixtures\incident-2026-12-10\resolver.jsonl
py -m nir --db demo.db serve
```
Then open `http://127.0.0.1:8765/` in your browser. Stop with `Ctrl+C`.

There is **no committed one-click launcher or `.exe`**. A parallel backup thread has written `START_PROJECT.bat` (double-click: sync from GitHub, import the demo if needed, open the viewer) plus `SYNC_NOW.bat`, `CHECK_STATUS.bat` and `SYNC_README.md`; at audit time they were uncommitted, labelled "not tested on Windows" by their author, and I did not run them. `demo.sh` is a Linux/macOS shell script and will not run in PowerShell. The commands above were verified on Linux in this audit (with `python3` instead of `py`); they have not been run on Windows.

**To add a real GUI:** a small `start.ps1` launcher (1 hour), file upload and import in the web viewer (1 to 2 days), then packaging as an `.exe` with PyInstaller or a desktop shell (2 to 4 days).

### العربي (مصري)

الخطوات بالتفصيل مع اللي المفروض تشوفه بعد كل أمر في [BEGINNER_GUIDE_AR.md](BEGINNER_GUIDE_AR.md).

**اللي قدرت أشوفه على جهازك الويندوز** (أسماء الفولدرات بس؛ ما قدرتش أفتحها ولا أشغّل أوامر): فيه `AppData\Local\Programs\Python` (يعني غالباً Python متسطّب، بس مش عارف النسخة)، وفيه `C:\Program Files\Wireshark` (وغالباً TShark جواه)، وكمان `Npcap` و`Git` و`nodejs` و`WSL` و`Suricata`. المشروع لسه مش متنزّل على جهازك.

**أقصر طريقة تشغّله (PowerShell):** الأوامر اللي فوق. وبعدين افتح `http://127.0.0.1:8765/` في المتصفح. وتقفله بـ `Ctrl+C`.

**مفيش زرار تشغيل واحد متعمله commit ولا ملف `.exe`.** فيه thread تانية (بتاعة الـ backup) كتبت `START_PROJECT.bat` (دبل كليك: يعمل sync من GitHub، ويستورد البيانات التجريبية، ويفتح صفحة العرض)، بس وقت المراجعة كان لسه ما اتعملوش commit، ومكتوب عليه إنه ما اتجربش على Windows، وأنا ما شغلتوش. و`demo.sh` ده script لـ Linux/macOS ومش هيشتغل في PowerShell. الأوامر اللي فوق جربتها على Linux في المراجعة (بـ `python3` بدل `py`)، بس ما اتجربتش على Windows.

**عشان نعمل واجهة رسومية (GUI) حقيقية:** ملف `start.ps1` يشغّل كل حاجة بدبل كليك (ساعة شغل تقريباً)، وبعدين رفع الملفات من صفحة الويب (يوم أو اتنين)، وبعدين نعمله `.exe` (2 لـ 4 أيام).

---

## 8. First practical experience (summary)

### English

Three demos (beginner: synthetic incident; intermediate: mitmproxy HAR, no extra software needed; advanced: pcap + curl + k6 with TShark, custom thresholds, JSON output, your own claim) are in the beginner guides. All three were run in this audit on Linux and their real output is quoted there.

### العربي (مصري)

فيه تلات تجارب في الأدلة (guides): مبتدئ (حادثة تجريبية)، متوسط (ملف HAR من mitmproxy ومش محتاج أي برنامج زيادة)، ومتقدم (pcap مع curl و k6 باستخدام TShark، وتغيير الحدود، ومخرجات JSON، وإنك تضيف claim بنفسك). التلاتة اتشغلوا في المراجعة دي على Linux والمخرجات الحقيقية مكتوبة هناك.

---

## 9. Testing and verification

### English

All runs below were done by me during this audit, on clean copies made with `git archive` (so the shared folder was not touched), Linux, Python 3.13.18. Final numbers are for commit `c164f92` (with Zeek); the first pass on `ef44098` is shown for comparison.

| Run | Result | Meaning |
|---|---|---|
| Tests at `c164f92` **with** TShark 4.2.2 | **77 run, 77 passed, 0 skipped, 0 failed** (2.6 s) | everything passes |
| Tests at `c164f92` **without** TShark | **77 run, 65 passed, 12 skipped, 0 failed** (0.9 s) | the 12 skipped tests need TShark |
| Tests at `ef44098` (before Zeek) | 54/54 with TShark; 43 passed + 11 skipped without | Zeek added 23 tests, none broke |
| `sh demo.sh` at `c164f92` with TShark | exit code 0, 1,341 lines of output, 5.2 s, includes section 3b (Zeek) | full demo works |
| `sh demo.sh` without TShark (at `ef44098`) | exit code 0, pcap steps skipped with a message | degrades gracefully |
| Zeek importer by hand (default logs and site-policy logs) | 66 and 105 events written; DNS 801 ms / 1001 ms found; app `unknown` with default logs, 1501 ms with site policy | matches findings Z1–Z5 |
| `nir serve` | HTTP 200 on `/` | viewer works |
| REA 7.1.0 `npm ci` + 3 live calls | all succeeded; T1 value reproduced | REA evidence is reproducible |
| 120,000-event synthetic import | import 3.2 s, timeline 1.5 s, summary 1.3 s, DB 58 MB | fine for incident-sized data |
| Non-ASCII claim with `LC_ALL=C` | **crash** (`UnicodeEncodeError`) | bug, still present at `c164f92`; `PYTHONUTF8=1` works around it |

**Build status:** there is no compile step (pure Python). `pyproject.toml` declares the package; I did not build a wheel. **Runtime status:** working on Linux. **Integration status:** the six converters integrate with the importer and engine (tested end-to-end in `demo.sh`). **Windows:** not run.

**Known bugs / issues:**
1. Unicode output crash on non-UTF-8 locales (above).
2. `tests/test_compare.py` leaves a file open (`ResourceWarning`), harmless.
3. Tests use temporary directories with open SQLite connections; on Windows this sometimes causes cleanup errors (unverified risk).

**Missing test coverage:** real browser HAR; TShark versions other than 4.2.2 (your Windows Wireshark is probably newer); Zeek versions other than 9.0.2; IPv6 and TCP DNS; very large pcaps; concurrent web requests; Windows paths.

**What I personally verified in this audit:** the whole test suite (with and without TShark, before and after Zeek), the full demo, the Zeek importer by hand, every command in the beginner guides (on Linux), the web viewer, the REA installation and three live REA calls, the performance run, the Unicode bug and its workaround, the git history and working-tree state, and the folder names on your Windows PC.

### العربي (مصري)

كل اللي تحت أنا شغلته بنفسي في المراجعة، على نسخ نضيفة عملتها بـ `git archive` (عشان ما ألمسش الفولدر المشترك)، على Linux و Python 3.13.18. الأرقام النهائية على آخر commit `c164f92` (اللي فيه Zeek).

- **الـ tests مع TShark:** **77 من 77 نجحوا**، صفر فشل.
- **الـ tests من غير TShark:** 77 test، **65 نجحوا و12 اتعدّوا (skipped) و0 فشلوا**. الـ 12 دول محتاجين TShark.
- **قبل Zeek** كانوا 54؛ Zeek ضاف 23 test ومفيش حاجة قديمة باظت.
- **`demo.sh`:** خلص بنجاح (exit code 0) في 5.2 ثانية، وفيه جزء 3b بتاع Zeek.
- **Zeek بإيدي:** لقى الـ DNS البطيء (801 ms و1001 ms)؛ ووقت السيرفر `unknown` مع ملفات Zeek العادية، و1501 ms مع الـ policy بتاعنا. ده متطابق مع Z1 لـ Z5.
- **صفحة الويب:** رجّعت HTTP 200.
- **REA:** اتسطب وعملت 3 نداءات حية ونجحوا.
- **الأداء:** 120,000 event: الاستيراد 3.2 ثانية، والـ timeline 1.5 ثانية.
- **claim بالعربي مع `LC_ALL=C`:** **البرنامج وقع**، والـ bug لسه موجود في آخر نسخة؛ والحل المؤقت `PYTHONUTF8=1` نجح.

**الـ build:** مفيش compile (Python عادي). **التشغيل:** شغال على Linux. **Windows:** ما اتجربش.

**المشاكل المعروفة:** (1) مشكلة الحروف العربي. (2) test بيسيب ملف مفتوح (تحذير ملوش ضرر). (3) ممكن على Windows الـ tests تشتكي وهي بتمسح الملفات المؤقتة (مخاطرة ما اتأكدتش منها).

**تغطية tests ناقصة:** HAR من متصفح حقيقي، نسخ TShark و Zeek تانية، IPv6، الـ DNS على TCP، ملفات pcap كبيرة، Windows.

**اللي أنا اتأكدت منه بنفسي:** الـ tests كلها (قبل وبعد Zeek، بـ TShark ومن غيره)، الـ demo كامل، Zeek بإيدي، كل أوامر الأدلة (على Linux)، صفحة الويب، REA، قياس الأداء، الـ bug والحل المؤقت، تاريخ git، وأسماء الفولدرات على جهازك.

---

## 10. What is still missing

### English

| Pri | Item | Why it matters | What is required | Difficulty | Dependencies | Effort (estimate) | Expected improvement | REA could help? |
|---|---|---|---|---|---|---|---|---|
| P0 | Fix Unicode output (`encoding="utf-8"`) | crashes on Arabic text; likely on Windows | 3-line change + test | low | none | 1 hour | no crashes | no |
| P0 | Verify on Windows; add `start.ps1` | you use Windows; nothing verified there | run tests on Windows, launcher script, `py` vs `python` | low | Python on your PC | 0.5 day | you can actually run it | no |
| P1 | Confirm "branch" meaning | whole data model depends on it | your answer | trivial | you | minutes | correct scope | no |
| P1 | Verify browser HAR (Chrome/Firefox) | most common evidence in support tickets | record real HARs, REA `inspect_web_network_capture` | low | a browser | 0.5 to 1 day | trust for the most common input | yes |
| P1 | File upload/import in web viewer | beginners avoid the CLI | upload form, convert + import server-side | medium | none | 1 to 2 days | usable without commands | no |
| P2 | OpenTelemetry span importer | modern apps already emit traces | map span attributes/events to phases | medium | OTel sample data | 2 to 3 days | covers app-side evidence | partly |
| P2 | TLS handshake timing from pcap | HTTPS is the norm; TLS now only from tool timings | ClientHello → Finished edges from TShark | medium | TLS lab | 2 days | TLS phase on the wire | yes |
| P2 | Test against newer TShark (4.4/4.6) | Windows Wireshark is likely newer | CI matrix | low | TShark builds | 0.5 day | portability | yes (pcap client check) |
| P2 | Packaging (`pip install`, wheel, `.exe`) | easy install | PyInstaller or similar | medium | none | 2 to 4 days | one-click start | no |
| P3 | Live capture agent (per branch) | evidence exists before someone asks | dumpcap ring buffer or Zeek, upload | high | Npcap/libpcap, security review | 2 to 4 weeks | proactive | partly |
| P3 | Multi-user server, auth, RBAC, retention | team use | web framework, login, audit log | high | hosting | 4 to 8 weeks | enterprise readiness | no |
| P3 | Clock-offset correction | sources on different machines | apply estimated offsets with confidence | medium | NTP data | 1 week | better cross-source joins | no |
| P4 | Anomaly baselines per branch | know what "slow" means per site | rolling percentiles, change detection | medium | history | 2 weeks | fewer manual thresholds | no |
| P4 | AI incident summary (on top of evidence) | faster write-ups | LLM summarising the JSON output, citing `file:line` | medium | LLM API | 1 week | faster reviews | no |

### العربي (مصري)

الأولويات: **P0** = حاجات لازم تتصلح الأول (بتوقف الشغل)، **P1** = أساسية، **P2** = تحسينات مهمة، **P3** = قدرات متقدمة، **P4** = أفكار للمستقبل.

- **P0: تصليح الحروف العربي** (3 سطور، ساعة). من غيرها البرنامج بيقع لو فيه كلام عربي، وغالباً على Windows.
- **P0: التجربة على Windows وعمل `start.ps1`** (نص يوم). إنت بتستخدم Windows ومفيش حاجة اتجربت عليه.
- **P1: تأكيد معنى "branch"** (دقايق، منك إنت). هل قصدك فرع شبكة (مكان) زي ما افترضنا؟
- **P1: التأكد من HAR بتاع المتصفح** (نص يوم ليوم). ده أشهر ملف بييجي مع تيكتات الدعم. REA هيساعد.
- **P1: رفع الملفات من صفحة الويب** (يوم ليومين). عشان المبتدئ ما يحتاجش أوامر.
- **P2:** OpenTelemetry، توقيت TLS من الـ pcap، التجربة على نسخ TShark أحدث، و`.exe`.
- **P3:** agent بيسجل على طول في كل فرع (2-4 أسابيع)، سيرفر لأكتر من يوزر بتسجيل دخول وصلاحيات (4-8 أسابيع)، تصحيح فرق الساعات بين المصادر.
- **P4:** baseline لكل فرع يعرف "البطء" بالنسبة له إيه، وملخص بالذكاء الاصطناعي مبني على الأدلة ومعاه مصادرها.

الجدول الإنجليزي فوق فيه لكل بند: الصعوبة، الاعتماديات، المجهود المتوقع، والتحسن، وهل REA يقدر يساعد.

---

## 11. How to make it significantly better

### English

Recommendations, specific to this application (most valuable first):

1. **"Evidence always ready" mode with Zeek (importer now exists) or a pcap ring buffer.** The biggest weakness is that evidence must already exist. A tiny per-branch collector (Zeek logs, or `dumpcap` ring buffer keeping the last 30 minutes) means the answer is ready when the incident starts. *Greatest competitive advantage*: it turns `nir` from a forensic tool into an operational one, while keeping its honesty rules.
2. **Web upload + guided wizard.** Drop files, choose branch/service, get the answer. Removes the CLI barrier for NOC staff.
3. **W3C Trace Context / OpenTelemetry joins.** Use `traceparent` as `request_id` so network evidence joins application traces exactly instead of by inference.
4. **TLS from the wire** (handshake timing without decryption: ClientHello → ServerHello → Finished), and optional decryption with an SSLKEYLOGFILE.
5. **Clock-skew correction with confidence intervals.** Today offsets are reported; apply them using paired observations (same packet seen by two observers) and show the uncertainty.
6. **Per-branch baselines and change detection** (rolling median/MAD, CUSUM). Answers "is 120 ms DNS slow *for this branch*?". Simple statistics are enough; machine learning is not needed here.
7. **AI-written incident narrative that cites evidence.** An LLM reads `timeline --format json` and writes the summary, but every sentence must reference `file:line`; claims without evidence are rejected automatically. Useful, low risk, because the facts come from the engine.
8. **Performance:** batch inserts with `executemany`, WAL mode, and streaming TShark output (`-T ek`) for multi-GB pcaps; parallel conversion per file.
9. **Cross-platform packaging:** `pip install nir`, a Windows `.exe`, and a Docker image with TShark included, so the pcap path works identically everywhere.
10. **Security hardening for team mode:** authentication, role-based access, PII redaction of URLs/headers on import, signed evidence bundles (SHA-256 manifest) for legal/compliance chains of custody.
11. **Enterprise integrations:** export findings to Grafana/Prometheus, open tickets in Jira/ServiceNow, receive blackbox_exporter alerts as an import trigger.
12. **More REA research:** verify Chrome/Firefox HAR producers; analyse Suricata on the shared lab scenario (Zeek is done: Z1–Z5); use REA's Frida tools to confirm k6's DNS path at runtime; check Windows-specific DNS client behaviour (retry timing differs from glibc and Go).

**Which give the biggest competitive advantage:** (1) always-ready evidence, (3) exact trace-context joins, and (7) an evidence-cited AI narrative. Together they give something no single competitor offers: an answer in minutes, with proof, without someone capturing traffic by hand after the fact.

### العربي (مصري)

اقتراحات خاصة بالأبلكيشن ده (الأهم الأول):

1. **وضع "الأدلة جاهزة على طول"** بـ Zeek أو تسجيل pcap دوّار (ring buffer) بيحتفظ بآخر 30 دقيقة في كل فرع. أكبر عيب دلوقتي إن الأدلة لازم تكون موجودة قبلها. ده **أكبر ميزة تنافسية** لأنه يحوّل `nir` من أداة تحقيق بعد الحادثة لأداة تشغيل يومية، مع الحفاظ على قواعد الأمانة.
2. **رفع ملفات من صفحة الويب مع خطوات إرشادية.** ترمي الملفات، تختار الفرع والخدمة، وتاخد الإجابة. كده موظف الـ NOC مش محتاج سطر أوامر.
3. **الربط بـ W3C Trace Context / OpenTelemetry.** نستخدم `traceparent` (رقم التتبع اللي التطبيقات الحديثة بتبعته) كـ `request_id`، فأدلة الشبكة تتربط بالظبط بأدلة التطبيق بدل التخمين بالترتيب.
4. **TLS من الشبكة نفسها** (توقيت الـ handshake من غير فك تشفير)، واختيارياً فك التشفير بملف SSLKEYLOGFILE.
5. **تصحيح فرق الساعات** بين الأجهزة مع إظهار نسبة عدم التأكد.
6. **Baseline لكل فرع** باستخدام إحصاء بسيط (median، MAD، CUSUM) عشان يجاوب "هل 120 ms DNS بطيء *بالنسبة للفرع ده*؟". مش محتاجين machine learning هنا، الإحصاء البسيط كفاية.
7. **ملخص مكتوب بالذكاء الاصطناعي بس كل جملة فيه ليها مصدر** `file:line`؛ أي جملة من غير دليل تترفض أوتوماتيك. مفيد ومخاطرته قليلة لأن الحقايق جاية من المحرك.
8. **الأداء:** إدخال البيانات على دفعات، وضع WAL في SQLite، وقراءة TShark بالتدريج للملفات الكبيرة جداً.
9. **التشغيل على كل الأنظمة:** `pip install`، و`.exe` لـ Windows، وDocker image فيها TShark.
10. **الأمان لوضع الفريق:** تسجيل دخول، صلاحيات، إخفاء البيانات الحساسة من الروابط والـ headers، وحزم أدلة موقّعة للمتطلبات القانونية.
11. **تكامل مع أنظمة الشركات:** Grafana و Prometheus و Jira و ServiceNow.
12. **أبحاث REA زيادة:** HAR من Chrome و Firefox، تحليل Suricata على نفس المعمل (Zeek خلص: Z1 لـ Z5)، استخدام Frida في REA عشان نتأكد من مسار الـ DNS في k6 وقت التشغيل، وسلوك الـ DNS في Windows.

**أكتر حاجات هتدينا تفوق:** رقم 1 (أدلة جاهزة على طول) ورقم 3 (ربط دقيق بالـ trace) ورقم 7 (ملخص ذكي بمصادر). مع بعض بيدّوا حاجة مفيش منافس واحد بيدّيها: إجابة في دقايق، ومعاها الدليل، من غير ما حد يسجّل الشبكة بإيده بعد ما المشكلة تحصل.

---

## 12. Development roadmap (summary)

### English

Details, acceptance criteria and effort per stage: [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md).

| Stage | Main content | Effort (estimate) |
|---|---|---|
| Current: v0.2.0 + Zeek (`c164f92`) | offline CLI, 6 converters (incl. Zeek), viewer, 77 tests | done |
| Fully functional MVP: v0.3 | Unicode fix, Windows verified + `start.ps1`, "branch" confirmed | 2 to 3 days |
| Alpha: v0.5 | web upload, browser HAR verified, OTel importer, TLS from pcap, pip/exe packaging | 2 to 3 weeks |
| Beta: v0.8 | per-branch collector (ring buffer / Zeek), trace-context joins, clock correction, real-network pilot | 4 to 6 weeks |
| Stable: v1.0 | docs, upgrade/migration, large-pcap performance, security review | 3 to 4 weeks |
| Production-ready: v1.x | multi-user server, auth, retention, monitoring of itself, backups | 4 to 8 weeks |
| Enterprise: v2 | RBAC/SSO, multi-tenant, integrations (Grafana, Jira, ServiceNow), signed evidence, SLAs | 3 to 6 months |

### العربي (مصري)

التفاصيل ومعايير القبول والمجهود لكل مرحلة في [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md). باختصار: النسخة الحالية 0.2.0 ومعاها Zeek → MVP كامل في 2-3 أيام (تصليح الحروف، Windows، تأكيد معنى branch) → Alpha في 2-3 أسابيع (رفع ملفات، HAR متصفح، OpenTelemetry، TLS، `.exe`) → Beta في 4-6 أسابيع (تجميع على طول في الفروع، تجربة على شبكة حقيقية) → Stable في 3-4 أسابيع → Production في 4-8 أسابيع (أكتر من يوزر، تسجيل دخول) → Enterprise في 3-6 شهور. كل الأرقام دي تقديرات.

---

## 13. Commercial and real-world potential

### English

All of this is assumption and estimate, not market research.

- **Who might pay:** companies with many branches (banks, retail chains, logistics, hospitals, telecom resellers), managed service providers (MSPs) who run NOCs for clients, and SaaS companies with heavy "it's slow" support load.
- **Business models:** open-core (free CLI, paid team server); per-branch subscription for the collector; MSP licensing; paid support/consulting for incident reviews.
- **Free vs premium (suggestion):** free = CLI, all converters, local viewer, reports. Premium = always-on collectors, multi-user server, SSO/RBAC, retention, integrations, signed evidence bundles.
- **What blocks adoption today:** no live collection, no installer, single user, not tested on real enterprise networks, no TLS-from-wire, unknown vendor (trust), and competitors already deployed (Datadog, Kentik, ThousandEyes, Elastic).
- **What would make it competitive:** always-ready evidence per branch, exact trace joins, evidence-cited reports that save hours in post-incident reviews, and very easy deployment.
- **Licensing considerations:** `nir` is MIT and uses only the standard library, which is commercially friendly. TShark/Wireshark is GPL-2.0: calling it as a separate program is the common, generally accepted approach, but **bundling** it in an installer means shipping GPL software with its source offer; get legal review. k6 (AGPL-3.0) and Grafana Tempo (AGPL-3.0) were only run/read, not bundled; bundling or offering them as a service has AGPL obligations. Elastic `x-pack` is source-available, not open source. REA (MIT) is a development tool and not part of the product.

### العربي (مصري)

كل ده افتراضات وتقديرات، مش دراسة سوق.

- **مين ممكن يدفع:** الشركات اللي ليها فروع كتير (بنوك، سلاسل محلات، شركات شحن، مستشفيات)، الشركات اللي بتدير الشبكات لعملاء (MSPs)، وشركات الـ SaaS اللي بيجيلها تيكتات "بطيء" كتير.
- **نماذج الربح:** open-core (النسخة الأساسية مجانية والسيرفر للفرق بفلوس)، اشتراك لكل فرع، تراخيص للـ MSPs، ودعم واستشارات.
- **مجاني ومدفوع (اقتراح):** المجاني: الـ CLI وكل المحوّلات والعرض المحلي والتقارير. المدفوع: التجميع على طول، سيرفر لأكتر من يوزر، تسجيل دخول موحد SSO وصلاحيات، تكامل مع أنظمة تانية، وحزم أدلة موقّعة.
- **إيه اللي يمنع الناس تستخدمه النهارده:** مفيش تجميع مباشر، مفيش installer، يوزر واحد، ما اتجربش على شبكات شركات حقيقية، مفيش TLS من الشبكة، اسم جديد محدش يعرفه، ومنافسين موجودين فعلاً (Datadog، Kentik، ThousandEyes، Elastic).
- **إيه اللي يخليه منافس:** أدلة جاهزة على طول في كل فرع، ربط دقيق بالـ traces، تقارير بمصادرها بتوفر ساعات، وتثبيت سهل جداً.
- **الرخص:** `nir` رخصته MIT ومش بيستخدم مكتبات خارجية، وده كويس تجارياً. TShark رخصته GPL-2.0: تشغيله كبرنامج منفصل طريقة شائعة ومقبولة، بس لو **حطيته جوه الـ installer** يبقى بتوزع برنامج GPL ولازم توفر الكود بتاعه؛ محتاج مراجعة قانونية. k6 و Tempo رخصتهم AGPL-3.0، واحنا شغلناهم أو قرينا عنهم بس، ما ضمّناهمش. وREA أداة تطوير، مش جزء من المنتج.

---

## 14. Final honest verdict

### English

1. **What have you actually built?** An offline, evidence-first CLI tool (plus a small local web viewer) that imports network evidence from six kinds of tools (including Zeek) and its own format, rebuilds per-request timelines, and reports which phase (DNS, TCP, TLS, app, transfer) the delay started in, with `file:line` proof for every number.
2. **Does it currently work?** Yes, on Linux: 77/77 tests pass with TShark (65 pass + 12 skipped without), and the full demo exits 0. One bug: non-ASCII text on non-UTF-8 systems.
3. **Can I use it today?** Yes, on your own evidence files, from PowerShell with `py -m nir ...` (expected to work; not yet run on Windows). Set `$env:PYTHONUTF8 = "1"` first.
4. **What can I do with it right now?** Import pcap / curl / HAR / k6 / blackbox / Zeek / JSONL evidence, see timelines, get Markdown reports and statistics, compare tools, browse locally.
5. **Did you genuinely use REA?** Yes. 25 recorded calls across 7.0.0 and 7.1.0, plus 3 new live calls in this audit, through a local MCP client. Not through a Claude connector.
6. **What exactly did REA contribute?** Twelve verified findings about how curl, TShark, mitmproxy, k6 and Zeek really behave, each turned into a design rule and a regression test. It wrote no code.
7. **How much of the original vision has been achieved?** About 90% of the MVP; about 46% (estimate) of a full deployable product.
8. **Three biggest weaknesses:** evidence must already exist (no live collection); single-user CLI with no installer and unverified on Windows; validated only on lab traffic.
9. **Three strongest features:** refuses to guess (unknown/skipped/ambiguous, never invented numbers); per-source measurement with disagreement flags and fixes for real upstream blind spots (K1, T3, Z1–Z5); full traceability to file, line and packet frame.
10. **Next most important step:** fix the Unicode bug and verify on your Windows PC with a `start.ps1` launcher (half a day), then verify a real browser HAR, the most common evidence in support tickets.
11. **How close to a professional commercial product?** Far. Roughly the beta stage is 2 to 3 months of focused work away, production-ready about 4 to 6 months (estimate).
12. **Simplest way to launch it right now:** download `network-incident-recorder-audit.zip` from the project files, extract it to `Documents`, open PowerShell in that folder, run the four commands in §7, open `http://127.0.0.1:8765/`.

### العربي (مصري)

1. **إيه اللي اتعمل فعلاً؟** أداة سطر أوامر بتشتغل offline (ومعاها صفحة ويب محلية صغيرة) بتستورد أدلة الشبكة من 6 أنواع أدوات (منهم Zeek) ومن صيغتها الخاصة، وتبني timeline لكل request، وتقولك التأخير بدأ في أنهي مرحلة (DNS، TCP، TLS، app، transfer)، ومع كل رقم الدليل بتاعه `file:line`.
2. **شغال دلوقتي؟** آه، على Linux: 77 من 77 test نجحوا مع TShark (و65 نجحوا و12 اتعدّوا من غيره)، والـ demo كامل خلص بنجاح. فيه bug واحد: الحروف غير الإنجليزية على الأنظمة اللي مش UTF-8.
3. **أقدر أستخدمه النهارده؟** آه، على ملفاتك، من PowerShell بـ `py -m nir ...` (المتوقع إنه يشتغل؛ لسه ما اتجربش على Windows). اكتب `$env:PYTHONUTF8 = "1"` الأول.
4. **أقدر أعمل بيه إيه دلوقتي؟** تستورد أدلة pcap و curl و HAR و k6 و blackbox و Zeek و JSONL، تشوف الـ timelines، تطلّع تقارير وإحصائيات، تقارن الأدوات، وتتصفح النتايج.
5. **استخدمت REA بجد؟** آه. 25 نداء متسجلين على النسختين 7.0.0 و7.1.0، و3 نداءات جديدة حية في المراجعة دي، عن طريق MCP client محلي. مش عن طريق connector في Claude.
6. **REA ساهم بإيه بالظبط؟** 12 نتيجة متأكد منها عن سلوك curl و TShark و mitmproxy و k6 و Zeek الحقيقي، كل واحدة اتحولت لقاعدة في التصميم و test. **وما كتبش أي كود.**
7. **وصلنا لكام من الفكرة الأصلية؟** حوالي 90% من الـ MVP، وحوالي 46% (تقدير) من منتج كامل ينفع ينزل.
8. **أكبر 3 عيوب:** الأدلة لازم تكون موجودة قبلها (مفيش تجميع مباشر)؛ أداة سطر أوامر ليوزر واحد من غير installer وما اتجربتش على Windows؛ اتجربت على traffic معمل بس.
9. **أقوى 3 مميزات:** ما بيخمّنش أبداً (unknown و skipped و ambiguous بدل أرقام مخترعة)؛ بيقيس كل مصدر لوحده ويعلّم على الاختلاف ويصلّح عيوب حقيقية في أدوات تانية (K1 و T3 و Z1-Z5)؛ وكل رقم ليه مصدر لحد الملف والسطر ورقم الباكت.
10. **أهم خطوة جاية:** تصليح bug الحروف والتجربة على جهازك الويندوز مع ملف `start.ps1` (نص يوم)، وبعدين نتأكد من ملف HAR حقيقي من المتصفح لأنه أشهر دليل بييجي مع تيكتات الدعم.
11. **قريبين قد إيه من منتج تجاري احترافي؟** لسه بعيد. مرحلة الـ beta محتاجة حوالي 2-3 شهور شغل مركز، والـ production حوالي 4-6 شهور (تقدير).
12. **أبسط طريقة أشغّله دلوقتي:** نزّل `network-incident-recorder-audit.zip` من ملفات المشروع، فكّه في `Documents`، افتح PowerShell في الفولدر ده، اكتب الأربع أوامر اللي في جزء 7، وافتح `http://127.0.0.1:8765/`.
