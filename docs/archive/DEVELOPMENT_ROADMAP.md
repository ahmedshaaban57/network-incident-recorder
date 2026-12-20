# Development roadmap

Starting point: commit `c164f92` (2026-12-12), package version 0.2.0 plus the Zeek importer. All efforts are **estimates** for one experienced developer working with Claude; they assume no surprises from real-world data. English first, then Egyptian Arabic.

خطة التطوير. نقطة البداية: الـ commit `c164f92`. كل المدد **تقديرات** لمطوّر واحد شغال مع Claude.

---

## English

### Stage 0: Current version (v0.2.0 + Zeek) — done

- **Features:** offline CLI (`import`, `convert`, `timeline`, `report`, `summary`, `serve`); converters for pcap (TShark), curl, HAR, k6, blackbox_exporter, Zeek; local read-only web viewer; 12 REA-backed findings.
- **Verified:** 77/77 tests with TShark on Linux; `sh demo.sh` exit 0.
- **Known gaps:** Unicode output bug; never run on Windows; no installer; lab data only.

### Stage 1: Fully functional MVP (v0.3) — about 2 to 3 days

- **Required features:** UTF-8 everywhere (`encoding="utf-8"` in `nir/cli.py` lines 87 and 137, `sys.stdout.reconfigure`); `start.ps1` (Windows) and `start.sh` launchers that import the demo and open the viewer; fix `ResourceWarning`; confirm with you that "branch" means a network site.
- **Engineering work:** run the 77 tests on Windows (GitHub Actions `windows-latest` + your PC); test with the TShark version shipped by the current Wireshark Windows installer.
- **Acceptance criteria:** on a clean Windows 11 machine with Python 3.12, double-clicking `start.ps1` opens the viewer with the demo data; all tests pass on Windows and Linux; a report containing Arabic text is written correctly.

### Stage 2: Alpha (v0.5) — about 2 to 3 weeks

- **Required features:** upload evidence files in the web viewer (drag and drop, auto-detect type, convert, import); browser HAR (Chrome, Firefox) verified with REA; OpenTelemetry span importer (W3C `traceparent` as `request_id`); TLS handshake timing from pcap; `pip install` wheel and a Windows `.exe` (PyInstaller).
- **Engineering work:** an upload handler with size limits and safe temporary files; REA lab runs for browser HAR and TLS; a CI matrix (Windows, Linux, macOS; Python 3.10–3.13; two TShark versions).
- **Acceptance criteria:** a non-technical user can go from "I have a HAR file" to a report without typing a command; TLS phase appears for HTTPS pcaps and agrees with curl within max(5 ms, 10%); 100+ tests pass on all CI targets.

### Stage 3: Beta (v0.8) — about 4 to 6 weeks

- **Required features:** per-branch collector ("evidence always ready"): either Zeek with our site policy, or a `dumpcap` ring buffer keeping the last N minutes, shipping evidence to a central nir; clock-offset correction with confidence; per-branch baselines (rolling median/MAD) to suggest thresholds.
- **Engineering work:** collector packaging for Linux and Windows (Npcap); secure upload (TLS, tokens); retention; a pilot on one real (non-lab) network with your permission.
- **Acceptance criteria:** in the pilot, an incident at a branch can be explained from collected evidence within 5 minutes without anyone capturing traffic by hand; no evidence lost over one week; findings reviewed by a network engineer agree with their manual analysis.

### Stage 4: Stable (v1.0) — about 3 to 4 weeks

- **Required features:** schema versioning and DB migrations; large-pcap performance (streaming TShark output, batch inserts, WAL); complete user docs (EN/AR); security review.
- **Acceptance criteria:** 1 GB pcap converts in under 5 minutes on a laptop; upgrade from v0.8 keeps all data; no high-severity findings in the security review.

### Stage 5: Production-ready (v1.x) — about 4 to 8 weeks

- **Required features:** multi-user server (login, roles: viewer/analyst/admin), audit log, backups, health monitoring of nir itself, PII redaction (URLs, headers) on import, HTTP API for automation.
- **Acceptance criteria:** runs as a service for a team of 10+ for a month without data loss; every action is audited; redaction tests pass.

### Stage 6: Enterprise-grade (v2) — about 3 to 6 months

- **Required features:** SSO (SAML/OIDC), multi-tenant (for MSPs), integrations (Grafana, Prometheus alerts as triggers, Jira/ServiceNow tickets), signed evidence bundles for chain of custody, evidence-cited AI incident narratives, high availability.
- **Acceptance criteria:** a paying pilot customer; documented SLAs; third-party penetration test passed; licensing review of any bundled GPL/AGPL component.

### Summary table

| Stage | Version | Key deliverable | Effort (estimate) | Cumulative |
|---|---|---|---|---|
| Current | 0.2.0 + Zeek | offline CLI, 6 converters, 77 tests | done | - |
| MVP | 0.3 | works on Windows, Unicode fixed | 2–3 days | ~0.5 week |
| Alpha | 0.5 | upload UI, browser HAR, OTel, TLS, `.exe` | 2–3 weeks | ~3.5 weeks |
| Beta | 0.8 | per-branch collector, real pilot | 4–6 weeks | ~2.5 months |
| Stable | 1.0 | migrations, performance, docs, security | 3–4 weeks | ~3.5 months |
| Production | 1.x | multi-user, auth, API | 4–8 weeks | ~5.5 months |
| Enterprise | 2.0 | SSO, multi-tenant, integrations | 3–6 months | ~9–12 months |

---

## العربي (مصري)

### المرحلة 0: النسخة الحالية (0.2.0 ومعاها Zeek) — خلصت

- **فيها:** سطر أوامر بيشتغل offline، ومحوّلات لـ pcap و curl و HAR و k6 و blackbox_exporter و Zeek، وصفحة عرض محلية، و12 نتيجة من REA.
- **اتأكد منها:** 77 من 77 test على Linux، والـ demo بيخلص بنجاح.
- **ناقصها:** bug الحروف العربي، ما اتجربتش على Windows، مفيش installer، وبيانات معمل بس.

### المرحلة 1: MVP كامل (0.3) — حوالي 2 لـ 3 أيام

- **المطلوب:** UTF-8 في كل حتة (تصليح سطرين في `nir/cli.py`)؛ ملف `start.ps1` لـ Windows يشغّل كل حاجة بدبل كليك؛ وتأكيد منك إن "branch" معناها فرع شبكة.
- **الشغل الهندسي:** نشغّل الـ 77 test على Windows، ونجرب نسخة TShark اللي بتيجي مع Wireshark على Windows.
- **معيار القبول:** على جهاز Windows 11 نضيف فيه Python 3.12، دبل كليك على `start.ps1` يفتح صفحة العرض بالبيانات التجريبية؛ والـ tests كلها تنجح؛ وتقرير فيه عربي يتكتب صح.

### المرحلة 2: Alpha (0.5) — حوالي 2 لـ 3 أسابيع

- **المطلوب:** رفع الملفات من صفحة الويب (سحب وإفلات، والبرنامج يعرف النوع لوحده)؛ HAR من Chrome و Firefox متأكد منه بـ REA؛ محوّل OpenTelemetry؛ توقيت TLS من الـ pcap؛ و`.exe` لـ Windows.
- **معيار القبول:** حد مش تقني يقدر من ملف HAR يوصل لتقرير من غير ما يكتب ولا أمر؛ ومرحلة TLS تظهر في الـ pcap وتتفق مع curl.

### المرحلة 3: Beta (0.8) — حوالي 4 لـ 6 أسابيع

- **المطلوب:** جهاز تجميع في كل فرع ("الأدلة جاهزة على طول") باستخدام Zeek أو تسجيل pcap دوّار؛ تصحيح فرق الساعات؛ و baseline لكل فرع.
- **الشغل الهندسي:** تغليف الـ collector لـ Linux و Windows، رفع آمن، وتجربة على شبكة حقيقية واحدة بإذنك.
- **معيار القبول:** حادثة في فرع تتفسر من الأدلة المتجمعة في أقل من 5 دقايق من غير ما حد يسجل بإيده؛ ومهندس شبكات يراجع النتايج ويلاقيها متفقة مع تحليله.

### المرحلة 4: Stable (1.0) — حوالي 3 لـ 4 أسابيع

- **المطلوب:** ترقية قاعدة البيانات من نسخة لنسخة من غير ما البيانات تضيع، أداء أحسن للملفات الكبيرة، توثيق كامل بالعربي والإنجليزي، ومراجعة أمنية.
- **معيار القبول:** ملف pcap حجمه 1 GB يتحوّل في أقل من 5 دقايق على لابتوب.

### المرحلة 5: جاهز للاستخدام الفعلي (1.x) — حوالي 4 لـ 8 أسابيع

- **المطلوب:** سيرفر لأكتر من يوزر بتسجيل دخول وصلاحيات، سجل لكل العمليات، نسخ احتياطي، إخفاء البيانات الحساسة، و API.
- **معيار القبول:** فريق من 10 أشخاص يستخدمه شهر من غير ما بيانات تضيع.

### المرحلة 6: مستوى الشركات الكبيرة (2.0) — حوالي 3 لـ 6 شهور

- **المطلوب:** تسجيل دخول موحد (SSO)، أكتر من عميل على نفس النظام (للـ MSPs)، تكامل مع Grafana و Jira و ServiceNow، حزم أدلة موقّعة، ملخصات بالذكاء الاصطناعي ليها مصادر، وتشغيل من غير توقف.
- **معيار القبول:** عميل تجريبي بيدفع، واختبار اختراق من جهة خارجية، ومراجعة الرخص.

**الخلاصة:** من النهارده لـ MVP كامل على Windows حوالي 2-3 أيام، لـ Beta حوالي شهرين ونص، ولمنتج للشركات الكبيرة حوالي 9 لـ 12 شهر. كل ده تقدير.
