# دليل المبتدئ (بالمصري): إزاي تشغّل nir على Windows

النسخة الإنجليزي: [BEGINNER_GUIDE_EN.md](BEGINNER_GUIDE_EN.md). المراجعة الكاملة: [PROJECT_AUDIT.md](archive/PROJECT_AUDIT.md).

**ملاحظة بصراحة.** كل أمر هنا أنا شغلته في المراجعة يوم 2026-12-12 (على الـ commit `c164f92`) على Linux (بكتابة `python3` بدل `py`)، والمربعات اللي مكتوب عليها "المفروض تشوف" هي المخرجات الحقيقية. **لسه ما اتجربتش على Windows.** Python و`nir` بيتصرفوا نفس التصرف على النظامين، فالمتوقع إنها تشتغل، ولو حصل حاجة مختلفة بص على جزء "حل المشاكل" في الآخر.

الأوامر نفسها بالإنجليزي لازم تتكتب زي ما هي (انسخها والصقها). الشرح بس اللي بالعربي.

## 0. إنت هتشغّل إيه؟

`nir` **مالوش برنامج بشاشة ولا ملف `.exe` ولا زرار تشغيل واحد**. بتستخدمه بطريقتين:
1. **أوامر بتكتبها في PowerShell** (دي الواجهة الأساسية). PowerShell ده الشباك الأزرق/الأسود اللي بتكتب فيه أوامر في Windows، وهو متسطب مع الويندوز.
2. **صفحة ويب على جهازك إنت** (`http://127.0.0.1:8765/`) بتعرض النتايج. العنوان `127.0.0.1` معناه "الجهاز ده نفسه"، يعني محدش غيرك يقدر يفتحها.

محتاج **PowerShell** و**متصفح** بس. مش محتاج CMD، ومش محتاج إنترنت بعد ما تنزّل الملف.

## 1. إيه اللي موجود على جهازك أصلاً

في المراجعة قدرت أشوف أسماء الفولدرات على اللابتوب بتاعك (ما قدرتش أفتحها ولا أشغّل حاجة):

| لقيت | معناه | محتاجه في إيه |
|---|---|---|
| `C:\Users\<اسمك>\AppData\Local\Programs\Python` | غالباً Python متسطب (مش عارف النسخة) | كل حاجة (لازم 3.10 أو أحدث) |
| `C:\Program Files\Wireshark` | Wireshark، وعادةً جواه `tshark.exe` | تجربة الـ pcap بس (التجربة المتقدمة) |
| `Git` و `nodejs` و `WSL` | أدوات مبرمجين تانية | مش محتاجهم لـ nir |
| مفيش فولدر `network-incident-recorder` | المشروع لسه مش على جهازك | الخطوة 2 |

## 2. نزّل المشروع على جهازك (مرة واحدة بس)

1. في مشروع Claude ده، افتح ملفات المشروع (Library) ونزّل **`downloads/network-incident-recorder-audit.zip`**. هينزل في فولدر `Downloads`.
2. افتح **PowerShell**: دوس زرار الويندوز، اكتب `PowerShell`، ودوس Enter.
3. انسخ السطر ده والصقه (كليك يمين جوه الشباك بيلصق) ودوس Enter:

```powershell
Expand-Archive -Path "$HOME\Downloads\network-incident-recorder-audit.zip" -DestinationPath "$HOME\Documents" -Force
```
*بيعمل إيه:* بيفك الضغط ويحط المشروع في فولدر Documents.
*المفروض تشوف:* ولا حاجة (لو مفيش رسالة يبقى نجح).

المسار الكامل للمشروع دلوقتي: **`C:\Users\<اسمك>\Documents\network-incident-recorder`** (وفي PowerShell تقدر تكتبه `$HOME\Documents\network-incident-recorder`، و`$HOME` معناها فولدر اليوزر بتاعك).

**طريقة تانية (بتتجهز في نفس الوقت، وأنا ما اتأكدتش منها):** فيه thread تانية بتجهز نسخة من المشروع على GitHub (خاصة بيك) ومعاها scripts بتعمل sync (مزامنة) لجهازك، وملف `START_PROJECT.bat` تدوس عليه دبل كليك فيستورد البيانات التجريبية ويفتح صفحة العرض. وقت المراجعة الملفات دي لسه ما اتعملهاش commit، واللي كتبها مكتوب عليها "ما اتجربتش على Windows". لما الـ thread دي تقولك إنها جاهزة، امشي على `docs/archive/SYNC_README.md` بدل الـ zip. كل الخطوات من 3 ورايح هي هي في الحالتين؛ بس اعمل `cd` للفولدر اللي استخدمته.

## 3. اتأكد من Python

```powershell
py --version
```
*المفروض تشوف:* حاجة زي `Python 3.12.x`. أي نسخة **3.10 أو أعلى** تمام.

لو ظهرلك "not recognized" (يعني مش متعرف)، جرب `python --version`. لو فتحلك Microsoft Store أو فشل، نزّل Python من https://www.python.org/downloads/windows/ وفي أول شاشة في التثبيت **علّم على "Add python.exe to PATH"** (دي بتخلي الويندوز يعرف مكان Python). بعدين اقفل PowerShell وافتحه تاني. ولو `python` هو اللي شغال عندك، اكتب `python` في كل حتة مكتوب فيها `py`.

## 4. شغّله (أقصر طريقة)

انسخ السطور دي واحد واحد:

```powershell
cd "$HOME\Documents\network-incident-recorder"
```
*بيعمل إيه:* `cd` معناها "ادخل الفولدر ده". *المفروض تشوف:* آخر السطر بقى `network-incident-recorder>`.

```powershell
$env:PYTHONUTF8 = "1"
```
*بيعمل إيه:* بيقول لـ Python يستخدم UTF-8 (نظام بيكتب كل اللغات). ده بيمنع مشكلة معروفة لقيتها في المراجعة: البرنامج بيقع لو فيه كلام عربي. الإعداد ده بيفضل شغال لحد ما تقفل الشباك. *المفروض تشوف:* ولا حاجة.

```powershell
py -m nir --db demo.db import fixtures\incident-2026-12-10\claims.jsonl fixtures\incident-2026-12-10\client_trace.jsonl fixtures\incident-2026-12-10\proxy.jsonl fixtures\incident-2026-12-10\resolver.jsonl
```
*بيعمل إيه:* `py -m nir` معناها "شغّل برنامج nir بـ Python". `--db demo.db` معناها "استخدم ملف قاعدة البيانات ده" (هيتعمل لوحده). و`import` بيستورد ملفات الحادثة التجريبية.
*المفروض تشوف:*
```
fixtures/incident-2026-12-10/claims.jsonl: 0 events, 2 claims, 0 duplicates ignored, 0 out of order, 0 rejected
fixtures/incident-2026-12-10/client_trace.jsonl: 5 events, 0 claims, 1 duplicates ignored, 1 out of order, 0 rejected
fixtures/incident-2026-12-10/proxy.jsonl: 13 events, 0 claims, 0 duplicates ignored, 4 out of order, 0 rejected
fixtures/incident-2026-12-10/resolver.jsonl: 1 events, 0 claims, 0 duplicates ignored, 0 out of order, 0 rejected
```
يعني: اتستورد كذا event، وفيه سطر مكرر اتشال (`duplicates ignored`)، وكذا سطر جه بترتيب زمني غلط (`out of order`) واتظبط. (على Windows ممكن المسارات تظهر بـ `\` بدل `/`.)

```powershell
py -m nir --db demo.db serve
```
*بيعمل إيه:* بيشغّل صفحة العرض.
*المفروض تشوف:* `nir dashboard on http://127.0.0.1:8765/  (database ...demo.db; Ctrl-C to stop)`. **ده معناه إنه اشتغل بنجاح.** الشباك هيفضل مشغول، وده طبيعي.

**افتح الواجهة:** افتح المتصفح وروح على **http://127.0.0.1:8765/**. اختار `branch-north / payments-api` ودوس الزرار. هتشوف 3 requests ومعاهم أعمدة waterfall (كل عمود بيوري كل مرحلة أخدت قد إيه).

**تقفله إزاي:** اضغط على شباك PowerShell ودوس **Ctrl+C**.

## 4. أسهل طريقة (جديد): دبل كليك على START_NIR.bat

دوس دبل كليك على **`START_NIR.bat`** في فولدر المشروع. أول مرة هيثبت كل اللي محتاجه جوه الفولدر ده (حوالي دقيقة، ومحتاج إنترنت مرة واحدة بس). بعد كده المتصفح هيفتح على **http://127.0.0.1:8765/**: اسحب ملف الكابتشر أو اللوج وارميه على الصفحة، اكتب الفرع (branch) والخدمة (service)، ودوس **Find where the delay started**. سيب الشباك الأسود مفتوح طول ما انت شغال، واقفله لما تخلص. `START_NIR.bat demo` بيوريك مثال صغير. لو Python أو Wireshark مش موجودين، الشباك هيقولك وهيديك لينك التحميل.

## 4أ. الطريقة السهلة (جديد في v0.3): INSTALL.bat وبعدين ضيف الأدلة بتاعتك

نسختك على اللابتوب في `C:\Users\Asus\Desktop\Projects\Network Incident Recorder\network-incident-recorder` وبتتحدّث لوحدها من GitHub (`SYNC_NOW.bat`).

1. **التثبيت مرة واحدة.** دوس دبل كليك على `INSTALL.bat` في الفولدر ده.
   *بيعمل إيه:* بيدوّر على Python، يعمل فولدر خاص اسمه `.venv` لـ nir، يسطّب nir جوّاه، ويلاقي TShark بتاع Wireshark في `C:\Program Files\Wireshark` (وبيحفظ `NIR_TSHARK` عشان متحتاجش تغيّر الـ PATH).
   *المفروض تشوف* سطور خضرا آخرها `nir is installed.` لو ظهر كلام أحمر، انسخه وابعته لـ Claude.
2. **شغّل الواجهة.** دبل كليك على `START_PROJECT.bat`. المتصفح هيفتح على **http://127.0.0.1:8765/**. أول مرة الصفحة هتبقى فاضية وده طبيعي (`START_PROJECT.bat demo.db` بيوريك مثال جاهز).
3. **ضيف الأدلة من غير ما تكتب أوامر.** في خانة **Add evidence**: اكتب الـ **Branch** (يعني الموقع/الفرع، مثلاً `cairo-office`) والـ **Service** (مثلاً `payments-api`)، وبعدين اسحب الملفات وارميها على المربع المتقطّع ودوس **Upload and import**. بيتعرّف على pcap/pcapng (Wireshark)، وHAR (من المتصفح: DevTools ثم Network ثم *Export HAR*؛ خد بالك إن لحد دلوقتي ملفات HAR اللي اتعملت بـ Playwright بس هي اللي اتجربت)، وcurl JSON، وk6 JSON، وblackbox، ولوجات Zeek، وOpenTelemetry OTLP JSON، وملفات nir JSONL، وملفات `.zip` فيها أي حاجة من دول.
   *المفروض تشوف* جدول فيه كل ملف، اتعرف إنه إيه، واتضاف منه كام event. دوس **Show the timeline**.
4. **نفس الكلام من PowerShell** (وإنت جوّه فولدر المشروع):
   ```powershell
   .\NIR.bat --db incidents.db add "C:\captures\slow.pcapng" --branch cairo-office --service payments-api
   .\NIR.bat --db incidents.db timeline --branch cairo-office --service payments-api
   ```
   *بيعمل إيه:* السطر الأول بيتعرّف على الـ capture ويحوّله ويضيفه، والتاني بيقولك التأخير بدأ فين.
5. **الـ captures بتاعة HTTPS.** من غير مفاتيح، nir برضه بيقيس DNS وTCP و**الـ TLS handshake** (يعني لو الـ handshake بطيء هيبان)، بس وقت رد السيرفر هيفضل `unknown` لأن الداتا متشفّرة. لو عايزه كمان، خلّي المتصفح يسجّل مفاتيح الـ TLS: في PowerShell اكتب `$env:SSLKEYLOGFILE = "$HOME\Desktop\tls-keys.txt"`، واقفل كل شبابيك Chrome/Edge الأول، وبعدين افتح المتصفح **من نفس شباك PowerShell ده** (`start chrome`)، واعمل المشكلة تاني وWireshark شغّال، وبعدين ارفع الـ capture **ومعاه** `tls-keys.txt` مع بعض. خلّي ملف المفاتيح ده سرّي وامسحه بعدها: أي حد معاه يقدر يقرا الـ capture ده.
6. الملفات اللي بترفعها ونسخها المتحوّلة بتتحفظ جنب الداتابيز في `incidents.db.evidence\` عشان كل رقم في التقرير يفضل بيشاور على ملف موجود فعلاً. الفولدر ده عمره ما بيترفع على GitHub (`.gitignore`).

## 5. بكرة (تشغيل تاني)

افتح PowerShell واكتب:
```powershell
cd "$HOME\Documents\network-incident-recorder"
$env:PYTHONUTF8 = "1"
py -m nir --db demo.db serve
```
البيانات اللي استوردتها لسه في `demo.db`، مش محتاج تستورد تاني.

## 6. التحديث

مفيش تحديث أوتوماتيك. لما يبقى فيه نسخة جديدة في ملفات المشروع، نزّل الـ zip الجديد وشغّل أمر `Expand-Archive` تاني بـ `-Force`. ملفات الـ `.db` بتاعتك مش جوه الـ zip، فمش هتتمسح. لو عايز تبدأ من الأول امسح `demo.db`.

## 7. التجارب العملية

### التجربة 1 (مبتدئ): اعرف الـ request البطيء ضيّع وقته فين

*الهدف:* تشوف إن req-001 كان بطيء بسبب الـ DNS، وreq-002 بسبب السيرفر، وإن فيه request دليله ناقص.
*محتاج قبلها:* تكون عملت خطوات 2 لـ 4 (البيانات اتستوردت).

اكتب:
```powershell
py -m nir --db demo.db timeline --branch branch-north --service payments-api
```
*المفروض تشوف (أول جزء):*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
req-001      2140 ms*      32 ms          -     230 ms          -  DNS resolution
req-002         18 ms      31 ms          -   3200 ms*          -  Application response (to first byte)
req-003       unknown      32 ms          -     245 ms          -  (none observed)
```
*تقراه إزاي:* علامة `*` معناها "عدّى الحد المسموح" (الـ DNS أكتر من 100 ms، والـ app أكتر من 1000 ms). req-001 قعد 2.14 ثانية في الـ DNS (يعني في تحويل الاسم لعنوان). req-002 قعد 3.2 ثانية مستني السيرفر يرد. req-003 الـ DNS بتاعه `unknown` لأن حدث بداية الـ DNS ضاع، و`nir` بيرفض يخمّن. العلامة `-` معناها مفيش مصدر سجّل المرحلة دي.

انزل تحت لحد **Claims (not evidence)** (يعني "ادعاءات، مش أدلة"): الادعاء اللي اتقال في الشات "DNS outage at branch-north is what made payments slow" اتراجع: `req-002: NOT supported, dns observed 18 ms`. يعني الادعاء كان صح جزئياً بس.

اعمل تقرير تبعته لحد:
```powershell
py -m nir --db demo.db report --branch branch-north --service payments-api --out my-report.md
notepad my-report.md
```
*المفروض تشوف:* `wrote my-report.md`، وبعدين Notepad يفتح التقرير وأوله عنوان "Where did the delay start?" (التأخير بدأ فين؟).

*تتأكد إنه اشتغل إزاي:* الجدول فيه `req-001 | **2140 ms*** (slow)` و`req-003 | unknown`.

### التجربة 2 (متوسط): اقرا ملف HAR من بروكسي

*الهدف:* تحلل ملف HAR (صيغة بيطلّعها المتصفح أو البروكسي وفيها كل الطلبات وأوقاتها) اتسجل بـ mitmproxy 12.3.1. مش محتاج أي برنامج زيادة.
*الملف:* `evidence\lab-har\mitmproxy.har` (موجود في المشروع).

```powershell
py -m nir convert har evidence\lab-har\mitmproxy.har --branch lab-proxy --service lab-web --out har.jsonl
```
*بيعمل إيه:* `convert` بيحوّل الملف لصيغة `nir`. *المفروض تشوف:* `wrote 28 events to har.jsonl`

```powershell
py -m nir --db demo.db import har.jsonl
py -m nir --db demo.db timeline --branch lab-proxy --service lab-web
```
*المفروض تشوف:*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
har-001      802 ms+*  (in dns+)    skipped     1.7 ms     0.6 ms  DNS resolution or TCP connect (source cannot separate them)
har-002       1.6 ms+  (in dns+)    skipped   1502 ms*     0.6 ms  Application response (to first byte)
har-003       1.4 ms+  (in dns+)    skipped     102 ms     0.5 ms  (none observed)
har-004       skipped    skipped    skipped     101 ms      43 ms  (none observed)
```
*تقراه إزاي:* علامة `+` معناها مدة مجمّعة. ملف HAR بتاع mitmproxy ما بيفصلش الـ DNS عن الـ TCP (نتيجة REA اسمها M1)، فـ `nir` بيقول "DNS أو TCP" بدل ما يلوم الـ TCP غلط. وhar-004 استخدم اتصال قديم، فالـ DNS والـ TCP `skipped` (ما حصلوش) مش `0 ms`.

اعمل refresh لصفحة المتصفح؛ هتلاقي `lab-proxy / lab-web` ظهر في القايمة.

**عشان تستخدم HAR من Chrome بتاعك:** افتح DevTools (زرار F12) → تبويب Network → اعمل نفس الحاجة البطيئة → كليك يمين → "Save all as HAR". وبعدين استخدم نفس الأمرين على ملفك. ⚠️ ملفات المتصفح بتستخدم الشكل القياسي اللي `nir` بيدعمه، بس الطريق ده **لسه ما اتجربش** على ملف حقيقي من Chrome أو Firefox.

### التجربة 2ب (متوسط): اقرا ملفات Zeek (مش محتاج برامج زيادة)

*الهدف:* تحلل ملفات كتبها Zeek 9.0.2 (برنامج بيراقب الشبكة على طول ويكتب سطر ملخص لكل اتصال) لنفس traffic المعمل. ملفات Zeek موجودة في المشروع، فمش محتاج Zeek ولا TShark.

```powershell
py -m nir convert zeek evidence\zeek\compare-rid-json --branch zeek --service lab-web --out zeek.jsonl
py -m nir --db demo.db import zeek.jsonl
py -m nir --db demo.db timeline --branch zeek --service lab-web
```
*المفروض تشوف:* `wrote 105 events to zeek.jsonl`، وبعدين سطور زي:
```
k6-001                      ~801 ms*    unknown    skipped     2.3 ms     0.0 ms  DNS resolution
k6-002                       ~0.5 ms    unknown    skipped   1501 ms*     0.1 ms  Application response (to first byte)
k6-003                     ~1001 ms*    unknown    skipped     0.5 ms     0.0 ms  DNS resolution
```
*تقراه إزاي:* Zeek لقى الـ DNS البطيء والسيرفر البطيء. الـ `tcp` مكتوب `unknown` لأن ملفات Zeek بتسجل إمتى الاتصال بدأ بس مش إمتى الـ handshake خلص (نتيجة REA اسمها Z4)، و`nir` مش بيخترع الرقم. الفولدر ده اتسجل بـ script صغير زيادة بتاعنا (`lab/zeek/nir-request-id.zeek`) بيسجل رقم الـ request ووقت الرد. لو استخدمت ملفات Zeek العادية (`evidence\zeek\compare`) هتلاقي عمود `app` كمان `unknown`.

### التجربة 3 (متقدم): اجمع load test مع packet capture

*الهدف:* تشوف إن k6 (أداة بتعمل ضغط على السيرفر) بيخبّي وقت الـ DNS، وإن لما تضيف تسجيل الباكتات (pcap) الحقيقة بتبان.
*محتاج:* TShark. اتأكد بالأمر ده:
```powershell
& "C:\Program Files\Wireshark\tshark.exe" --version
```
(العلامة `&` في PowerShell معناها "شغّل البرنامج اللي في المسار ده".) لو طبع `TShark (Wireshark) 4.x` كمل. لو لأ، شغّل installer بتاع Wireshark تاني واتأكد إن "TShark" متعلّم عليها. ⚠️ `nir` اتجرب على TShark 4.2.2 بس، ونسختك غالباً أحدث.

قول لـ `nir` مكان TShark (للشباك ده):
```powershell
$env:NIR_TSHARK = "C:\Program Files\Wireshark\tshark.exe"
```

الخطوة أ، k6 لوحده:
```powershell
py -m nir convert k6 evidence\compare\k6-out.json --branch cmp --service lab-web --out k6.jsonl
py -m nir --db adv.db import k6.jsonl
py -m nir --db adv.db timeline --branch cmp --service lab-web
```
*المفروض تشوف:*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
k6-001       802 ms+*     0.2 ms    skipped     2.5 ms     0.1 ms  DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)
k6-002        0.9 ms+     0.1 ms    skipped   1501 ms*     0.1 ms  Application response (to first byte)
k6-003      1001 ms+*     0.2 ms    skipped     0.7 ms     0.1 ms  DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)
```
k6 لوحده مش قادر يقول الـ 802 ms دول DNS ولا انتظار لاتصال.

الخطوة ب، ضيف الـ pcap:
```powershell
py -m nir convert pcap evidence\compare\compare.pcap --branch cmp --service lab-web --out pcap.jsonl
py -m nir --db adv.db import pcap.jsonl
py -m nir --db adv.db timeline --branch cmp --service lab-web
```
*المفروض تشوف:* `wrote 116 events to pcap.jsonl`، وبعدين
```
k6-001                ~801 ms*     0.0 ms    skipped     2.3 ms     0.0 ms  DNS resolution
k6-003               ~1001 ms*     0.0 ms    skipped     0.5 ms     0.0 ms  DNS resolution
```
*تقراه إزاي:* دلوقتي التأخير اتنسب للـ DNS. علامة `~` معناها إن الـ DNS اتربط بالاسم والترتيب (استنتاج)، والتفاصيل تحت بتشرح بالظبط إزاي. الـ 1001 ms بتوع k6-003 فيهم أول سؤال DNS ضاع، والـ `dns.time` بتاع TShark نفسه كان هيقول 0.4 ms بس (نتيجة REA اسمها T3).

الخطوة ج، إحصائيات وحد مخصوص و JSON:
```powershell
py -m nir --db adv.db summary --branch cmp --service lab-web
py -m nir --db demo.db timeline --branch branch-north --service payments-api --threshold app=200
py -m nir --db demo.db timeline --branch branch-north --service payments-api --format json > result.json
```
*المفروض تشوف:* في الـ summary: `dns  11 observed, 6 slow, median 800.6, p95 1001.6` (الوسيط والـ p95). ومع `app=200` (يعني خليت حد السيرفر 200 ms)، الـ app بتاع req-003 (245 ms) بقى عليه `*`. والملف `result.json` فيه نفس البيانات لبرامج تانية.

الخطوة د، ضيف ادعاء بنفسك (بالعربي، عشان تجرب الـ UTF-8). اعمل ملف `my-claim.jsonl` في Notepad فيه **سطر واحد**:
```
{"kind":"claim","ts":"2026-12-10T09:07:00Z","branch":"branch-north","service":"payments-api","author":"ahmed","text":"المشكلة من الـ DNS","asserted_phase":"dns"}
```
احفظه بصيغة UTF-8 في فولدر المشروع، وبعدين:
```powershell
py -m nir --db demo.db import my-claim.jsonl
py -m nir --db demo.db report --branch branch-north --service payments-api --out my-report.md
```
جزء الادعاءات في التقرير هيراجع ادعاءك على الأدلة. (من غير `$env:PYTHONUTF8 = "1"` الخطوة دي ممكن توقع البرنامج؛ ده الـ bug المعروف.)

### اختياري: شغّل الـ tests

```powershell
py -m unittest discover -s tests
```
*المتوقع على Linux:* `Ran 77 tests ... OK` لو TShark موجود، أو `OK (skipped=12)` من غيره. لسه ما اتجربتش على Windows.

## 8. حل المشاكل

| المشكلة | السبب | الحل |
|---|---|---|
| `py` is not recognized | الـ Python launcher مش موجود | استخدم `python`، أو سطّب Python تاني وعلّم على "Add to PATH" |
| `No module named nir` | إنت مش جوه فولدر المشروع | شغّل أمر `cd` اللي في خطوة 4 |
| `UnicodeEncodeError` | كلام عربي من غير وضع UTF-8 | اكتب `$env:PYTHONUTF8 = "1"` وجرب تاني |
| `tshark not found` | TShark مش متسطب أو الويندوز مش عارف مكانه | اكتب `$env:NIR_TSHARK` زي التجربة 3 |
| `already imported (same sha256), skipped` | استوردت نفس الملف مرتين | طبيعي، مفيش حاجة تتصلح |
| المتصفح بيقول "can't reach" | صفحة العرض مش شغالة | شغّل `serve` تاني وسيب الشباك مفتوح |
| الصفحة فيها سطر واحد بس، مثلاً "Open the dashboard with: dir3 dashboard" | برنامج **تاني** (مش nir) شغال على البورت 8765 | استخدم `START_PROJECT.bat` أو `NIR.bat dashboard`: nir دلوقتي بيعرف إن البورت مشغول، بيروح على 8766 (أو أول بورت فاضي)، بيطبع العنوان الصح ويفتحهولك لوحده |
| `no free port in 8765-8784` | 20 بورت ورا بعض مشغولين | اقفل البرامج التانية، أو `NIR.bat dashboard --port 9000` |
| الصفحة فاضية بعد `NIR.bat add ...` | الداتا راحت لقاعدة بيانات تانية | حدّث المشروع: `NIR.bat` دلوقتي دايماً بيستخدم `incidents.db` اللي في فولدر المشروع، نفس الملف اللي `START_PROJECT.bat` بيعرضه |
| الاستيراد بيطبع `rejected ...` | فيه سطر غلط (مثلاً وقت من غير timezone) | اقرا السبب المكتوب وصلّح السطر |
| `sh demo.sh` مش شغال | ده script لـ Linux | استخدم الأوامر اللي في الدليل ده |

## 9. محتاجين إيه عشان واجهة رسومية (GUI) حقيقية

النهارده: سطر أوامر وصفحة عرض بس. عشان GUI حقيقي محتاجين (تقديرات): ملف `start.ps1` تدوس عليه دبل كليك (حوالي ساعة)، ونموذج لرفع الملفات واستيرادها من صفحة الويب (يوم ليومين)، وتحويله لـ `.exe` على Windows (2 لـ 4 أيام). شوف [DEVELOPMENT_ROADMAP.md](archive/DEVELOPMENT_ROADMAP.md).
