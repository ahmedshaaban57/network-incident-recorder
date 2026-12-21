# تقرير الليلة (20-21 ديسمبر 2026)

الشغل اتقطع 4 مرات بسبب حد الاستخدام، وكمّلته كل مرة من مكان ما وقف. كل حاجة في PRs متراصّة فوق بعض، ومفيش حاجة اتعملها merge.

## 1. المراحل اللي خلصت

| المرحلة | بتعمل إيه في سطر | PR | الأرقام الحقيقية |
|---|---|---|---|
| 1 التنضيف | شلت الملفات القديمة والكود اللي مش بتاعنا مفيش منه، وعملت جدول الرخص | [#5](https://github.com/ahmedshaaban57/network-incident-recorder/pull/5) | 151 تست، كلهم OK |
| 2 دراسة المنافسين | قارنت NIR بـ 10 أدوات، وعملت 5 تحسينات أساسية | [#6](https://github.com/ahmedshaaban57/network-incident-recorder/pull/6)، [#7](https://github.com/ahmedshaaban57/network-incident-recorder/pull/7) لـ [#11](https://github.com/ahmedshaaban57/network-incident-recorder/pull/11) | CI أخضر |
| 3 التستات الصعبة | معمل بتأخير متعمد + curl و Chrome + مقارنة بـ TShark و Zeek و Suricata + fuzzing | [#12](https://github.com/ahmedshaaban57/network-incident-recorder/pull/12) | 3009 حالة: 2288 نجحت، 676 فشلت، 45 ما اتشغلتش |
| 4 تصليح اللي التستات لقته | PR لكل bug حقيقي | [#13](https://github.com/ahmedshaaban57/network-incident-recorder/pull/13) لـ [#18](https://github.com/ahmedshaaban57/network-incident-recorder/pull/18) | بعد التصليح: 2947 نجحت، 17 فشلت، 45 ما اتشغلتش. ولا فشل فيهم رقم غلط، وكل واحد له سبب مكتوب |
| 5 الواجهة البسيطة | اسحب الملف، تاخد جملة واحدة بتقول التأخير فين، و"More details" بتشرح كل رقم | [#19](https://github.com/ahmedshaaban57/network-incident-recorder/pull/19) | 234 تست OK |
| 6 تشغيل بضغطة | `START_NIR.bat` بيسطّب أول مرة ويفتح الصفحة | [#20](https://github.com/ahmedshaaban57/network-incident-recorder/pull/20) | متجرّب على Windows في CI |
| 7 جاهز لـ GitHub | README جديد بصور ونتايج التستات والحدود و Future work، و CI أسبوعي للتستات التقيلة، والـ version بقت 0.4.0rc1 | [#21](https://github.com/ahmedshaaban57/network-incident-recorder/pull/21) | نفس الأرقام |

## 2. اللي ما خلصش وليه

- **الملف الكبير (427 MB):** بقى يتحوّل في 5 دقايق بدل ما يقع، بس محتاج 4.35 GiB والحد 4 GiB. التصليح الكامل محتاج تغيير في التصميم (Future work).
- **معمل `tc netem` الحقيقي:** الكيرنل في الكلاود مفيهوش netem، فاستخدمت relay في user space. لازم يتجرب على WSL عندك.
- **8 حالات في المعمل** مش bugs: 3 سلوك Chrome (اتصال احتياطي) و 5 توقّع غلط في التست نفسه. سبتهم FAIL بأمانة.
- **REA:** مفيش أداة مقفولة رخصتها بتسمح، فملف `docs/rea-requests.md` مفيهوش طلبات.

- **CI على GitHub وقف:** من الساعة 09:06 UTC يوم 21 ديسمبر GitHub بيرفض يشغّل أي job: "recent account payments have failed or your spending limit needs to be increased". فـ PRs من #16 لـ #21 باينة حمرا بس مفيش تست اتشغّل أصلاً. التستات كلها عدّت عندي (234 تست OK)، وقبل الوقف كان CI على #12 لـ #15 و #18 أخضر، و #16 و #17 كان فيهم fuzz case اتصلّحت قبل الوقف مباشرة. محتاج تظبط Billing & plans في GitHub، وبعدها أعمل re-run.

## 3. التحميلات

**اللي نزّلته بموافقتك المسبقة (على الكلاود بس):**

| الاسم | الحجم | المصدر |
|---|---|---|
| tshark + tcpdump + iproute2 | 28.8 MB | Ubuntu apt |
| Suricata 7.0.3 | 9.2 MB | Ubuntu apt |
| Zeek 9.0.2 | 165.7 MB | Docker Hub الرسمي |
| **الإجمالي** | **203.7 MB** | |

**مستنية موافقتك:**

| # | الاسم | بيعمل إيه | المرحلة | الحجم | فين | الرخصة |
|---|---|---|---|---|---|---|
| 1 | TShark 4.6 | نفس نسخة الـ CI علشان أجرب مشاكل 4.6 هنا | 3، 4 | حوالي 35 MB | الكلاود | GPL-2.0 |

Reply with the numbers you approve, for example OK 1, 3.

## 4. محتاجك في إيه

- **GitHub Billing:** ظبّط الـ spending limit أو الدفع علشان CI يشتغل تاني (Settings ثم Billing & plans).
- **ترتيب الـ merge:** PR 3، بعدين PR 4، بعدين #5، #6، #7، #8، #9، #10، #11، #12، #13، #14، #15، #16، #17، #18، #19، #20، #21.
- **على اللابتوب:** دبل كليك على `START_NIR.bat` (مرة و Python و Wireshark موجودين)، وشغّل معمل التستات بـ netem في WSL (الخطوات في `tests/hard/README.md`).
- **القرارات اللي خدتها مكانك:** D1 لـ D15 في `docs/DECISIONS.md`. أهمها: الـ tag `v0.4.0-rc1` على branch مش متعملها merge، وسبت فشل L3 و L4 من غير ما أغيّر التستات.
- **الـ tag:** الكلاود مش مسموح له يعمل push لـ tags أو releases (GitHub رد 403). اعمله انت: في GitHub روح Releases ثم "Draft a new release"، اكتب tag `v0.4.0-rc1`، اختار branch `claude/project-thread-5vxbdr-p7-release`، وعلّم "Set as a pre-release".
- **المرحلة 8** (الرخصة وإن الريبو يبقى public) مستنياك.
