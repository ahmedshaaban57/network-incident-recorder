"""Egyptian Arabic for the viewer: English source text -> translation (see nir/i18n.py).

The {names} must be the same on both sides, and so must HTML tags. Tool names, commands and protocol
names stay in English, because that is how they look on the screen the reader has to find them on.
"""

ARABIC = {
    # header, footer, general
    "Find where the delay started": "اعرف التأخير بدأ منين",
    "Incidents": "المشاكل المسجلة",
    "Compare": "مقارنة",
    "Learn": "اتعلم",
    "Switch light or dark colours": "بدّل بين الألوان الفاتحة والغامقة",
    "{name} runs only on this computer. Nothing you add is sent to the internet. Only the button \"Check my internet now\" "
    "contacts other addresses, when you press it.":
        "{name} شغال على الكمبيوتر ده بس. مفيش أي ملف بتضيفه بيتبعت على الإنترنت. زرار \"افحص النت دلوقتي\" بس هو اللي "
        "بيكلم عناوين برّه، ولما تضغط عليه بس.",
    "Measuring every step": "بنقيس كل خطوة",
    "Large captures can take a few minutes. Keep this page open.": "الملفات الكبيرة ممكن تاخد كام دقيقة. سيب الصفحة مفتوحة.",
    "Back": "ارجع",
    "Version": "نسخة",
    ", ": "، ",
    "none": "مفيش",
    # first visit and the upload form
    "A request was slow. Where did the time go?": "في طلب كان بطيء. الوقت راح فين؟",
    "Give {name} a recording of the traffic. It measures each step of every request and shows which one was slow, with "
    "the exact packet or line that proves it.":
        "ادّي {name} تسجيل لحركة الشبكة. هيقيس كل خطوة في كل طلب، ويوريك أنهي خطوة كانت بطيئة، ومعاها الـ packet أو السطر "
        "اللي بيثبت ده.",
    "Drop your file here": "ارمي الملف هنا",
    "or click to choose it": "أو اضغط عشان تختاره",
    "Packet capture (pcap, pcapng), browser HAR, curl output, Sysmon export, k6, blackbox, Zeek logs, OpenTelemetry "
    "traces, a TLS key log, or a .zip of them":
        "تسجيل شبكة (pcap أو pcapng)، أو HAR من المتصفح، أو ناتج curl، أو Sysmon، أو k6، أو blackbox، أو Zeek، أو "
        "OpenTelemetry، أو ملف مفاتيح TLS، أو ملف zip فيه أي حاجة منهم",
    "Chosen:": "اخترت:",
    "Where was it recorded? (branch, a place)": "اتسجل فين؟ (الفرع أو المكان)",
    "Which service was slow?": "أنهي خدمة كانت بطيئة؟",
    "Started at (only for curl or blackbox)": "بدأ الساعة كام (لملفات curl أو blackbox بس)",
    "Your file stays on this computer.": "ملفك بيفضل على الكمبيوتر ده.",
    "No file yet?": "لسه معندكش ملف؟",
    "Try the example incident": "جرّب المثال الجاهز",
    "It is made-up data that ships with the project.": "دي بيانات متألفة جاية مع المشروع.",
    "1. Record": "1. سجّل",
    "Save the traffic while the problem happens, for example with Wireshark. <a href='/learn#record'>How to record</a>":
        "سجّل حركة الشبكة والمشكلة بتحصل، مثلاً ببرنامج Wireshark. <a href='/learn#record'>إزاي أسجّل؟</a>",
    "2. Drop": "2. ارمي الملف",
    "Drop the file above and say where it was recorded and which service was slow.":
        "ارمي الملف فوق، واكتب اتسجل فين وأنهي خدمة كانت بطيئة.",
    "3. Read": "3. اقرا النتيجة",
    "Get one plain sentence, then click any request to see its journey.":
        "هتاخد جملة واحدة واضحة، وبعدها اضغط على أي طلب عشان تشوف رحلته.",
    "No events imported yet. Run <code>nir --db FILE add ...</code>.":
        "لسه مفيش بيانات. شغّل <code>nir --db FILE add ...</code>.",
    # choosing what to look at
    "Incident (place / service)": "المشكلة (المكان / الخدمة)",
    "nothing recorded": "مفيش حاجة متسجلة",
    "Only a time window": "فترة معينة بس",
    "From": "من",
    "Until": "لحد",
    "Apply": "طبّق",
    "Add another file": "ضيف ملف تاني",
    "View": "طريقة العرض",
    "Simple": "بسيط",
    "More details": "تفاصيل أكتر",
    "Report": "التقرير",
    "Bad input:": "في حاجة مكتوبة غلط:",
    # the answer
    "Answer": "الإجابة",
    "slowest step": "أبطأ خطوة",
    "longest step": "أطول خطوة",
    "under 0.1 ms": "أقل من 0.1 ms",
    "{step} to {host}": "{step} مع {host}",
    "Most of the delay was {where}: {ms}.": "أغلب التأخير كان في خطوة {where}: {ms}.",
    "In plain words: {step} took {ms} (request {request}).": "يعني خطوة {step} خدت {ms} (الطلب {request}).",
    "Other slow steps: {steps}.": "خطوات تانية بطيئة: {steps}.",
    "No step was slower than its limit. The longest step was {where}: {ms}.":
        "مفيش خطوة عدّت الحد بتاعها. أطول خطوة كانت {where}: {ms}.",
    "Error: {step} of request {request} {failure}.": "خطأ في {step} في الطلب {request}: {failure}.",
    "1 step could not be timed from this evidence;": "في خطوة واحدة ماقدرناش نقيسها من الملفات دي؛",
    "{n} steps could not be timed from this evidence;": "عدد الخطوات اللي ماقدرناش نقيسها من الملفات دي: {n}؛",
    "a delay there cannot be ruled out. \"More details\" says what to record next time.":
        "وممكن يكون فيها تأخير. صفحة \"تفاصيل أكتر\" بتقولك تسجّل إيه المرة الجاية.",
    "No requests found for this branch and service yet. Add a file above.": "لسه مفيش طلبات للمكان والخدمة دول. ضيف ملف من فوق.",
    "{name} found 1 request, but none of its steps could be timed from this evidence. Open \"More details\" to see what "
    "is missing.":
        "{name} لقى طلب واحد، بس مفيش ولا خطوة فيه ينفع تتقاس من الملفات دي. افتح \"تفاصيل أكتر\" عشان تشوف إيه الناقص.",
    "{name} found {n} requests, but none of their steps could be timed from this evidence. Open \"More details\" to see "
    "what is missing.":
        "{name} لقى طلبات عددها {n}، بس مفيش ولا خطوة فيها ينفع تتقاس من الملفات دي. افتح \"تفاصيل أكتر\" عشان تشوف إيه الناقص.",
    "Measured times from your evidence; anything estimated says so. {name} does not guess a cause.":
        "دي أوقات متقاسة من ملفاتك، وأي رقم تقديري مكتوب جنبه إنه تقدير. {name} مابيخمنش السبب.",
    "Requests checked": "طلبات اتفحصت",
    "Requests with a slow step": "طلبات فيها خطوة بطيئة",
    "Failed steps": "خطوات فشلت",
    "Steps the evidence cannot show": "خطوات الملفات مش بتوريها",
    # chart and journey
    "Slowest connections": "أبطأ الاتصالات",
    "Each bar is one request, from its first measured moment to its last. Click a request to see its journey.":
        "كل شريط طلب واحد، من أول لحظة اتقاست لآخر لحظة، والوقت ماشي من الشمال لليمين. اضغط على أي طلب عشان تشوف رحلته.",
    "Search request, server or program": "دوّر على طلب أو سيرفر أو برنامج",
    "Show requests that were slow in": "ورّيني الطلبات البطيئة في",
    "All": "الكل",
    "Slow: {step}": "بطيء في: {step}",
    "Order": "الترتيب",
    "Slowest first": "الأبطأ الأول",
    "As they happened": "بترتيب حدوثها",
    "(slow)": "(بطيء)",
    "nothing could be timed": "مفيش حاجة اتقاست",
    "No request matches this filter.": "مفيش طلب مطابق للاختيار ده.",
    "Showing the {shown} slowest of {total} requests. \"More details\" lists all of them.":
        "دول أبطأ {shown} من {total} طلب. صفحة \"تفاصيل أكتر\" فيها الكل.",
    "Two steps measured together": "خطوتين متقاسين مع بعض",
    "The journey of": "رحلة الطلب",
    "Failed": "فشلت",
    "Slow": "بطيئة",
    "Fine": "كويسة",
    "Unknown": "مش معروفة",
    "Unclear": "مش واضحة",
    "Did not happen": "ماحصلتش",
    "Already open": "الاتصال مفتوح من قبل",
    "An earlier request had already opened this connection, so the computer did not have to do this step again. Nothing is "
    "missing.":
        "في طلب قبله كان فاتح الاتصال ده، فالكمبيوتر مااحتاجش يعمل الخطوة دي تاني. مفيش حاجة ناقصة.",
    "Not encrypted": "من غير تشفير (http)",
    "This request used http://, not https://, so nothing was encrypted and there is no time to show. The step itself matters: "
    "on real websites (https) it protects your data, and it can be the slow one.":
        "الطلب ده كان http:// مش https://، يعني مفيش تشفير حصل، فمفيش وقت نعرضه. الخطوة نفسها مهمة: في المواقع الحقيقية "
        "(https) هي اللي بتحمي بياناتك، وممكن تبقى هي البطيئة.",
    "Part of the next step": "جزء من الخطوة اللي بعدها",
    "HTTP/3 connects and secures in one go, so the time is counted under \"Securing the connection\".":
        "HTTP/3 بيفتح الاتصال ويأمّنه مرة واحدة، فالوقت محسوب في خطوة Securing the connection.",
    "The evidence says this step did not happen for this request, for example because the computer still remembered the "
    "server's address.":
        "الدليل بيقول إن الخطوة دي ماحصلتش في الطلب ده، مثلاً عشان الكمبيوتر كان لسه فاكر عنوان السيرفر.",
    "Who does it:": "مين بيعملها:",
    "your computer asks, and a DNS server answers. It is usually run by your internet provider, or a public one such as "
    "8.8.8.8.":
        "الكمبيوتر بتاعك بيسأل، وسيرفر DNS بيرد. غالبًا بيبقى تبع شركة النت، أو سيرفر عام زي 8.8.8.8.",
    "your computer and the server. The time is one trip there and back, through your Wi-Fi, your router, your internet "
    "provider and the distance.":
        "الكمبيوتر بتاعك والسيرفر. الوقت هو مشوار واحد رايح جاي، بيعدّي على الواي فاي والراوتر وشركة النت، وبيزيد مع بُعد المسافة.",
    "your computer and the server, with one or two more trips over the same way.":
        "الكمبيوتر بتاعك والسيرفر، بمشوار أو اتنين زيادة على نفس الطريق.",
    "the server and its programs. One trip over the network is included.":
        "السيرفر والبرامج اللي عليه. ومحسوب معاهم مشوار واحد على الشبكة.",
    "the server sends and your line receives. The slowest part on the way sets the speed: the server, your internet "
    "provider, or your Wi-Fi.":
        "السيرفر بيبعت وخط النت بتاعك بيستقبل. أبطأ حتة في الطريق هي اللي بتحدد السرعة: السيرفر، أو شركة النت، أو الواي فاي.",
    "Not recorded": "مش متسجلة",
    "<b>{ms}</b>, and the limit for this step is {limit}.": "<b>{ms}</b>، والحد المسموح للخطوة دي {limit}.",
    "Where the number came from: {start} to {end}": "الرقم ده جه منين: من {start} لحد {end}",
    "Joined to this request by name and order, not by an ID (marked ~).":
        "اتربطت بالطلب ده بالاسم والترتيب، مش برقم تعريف (علامتها ~).",
    "To get this number next time:": "عشان تجيب الرقم ده المرة الجاية:",
    "Where the delay started, in full": "التأخير بدأ فين، بالتفصيل",
    # steps
    "Finding the server": "إيجاد عنوان السيرفر",
    "The computer asked a DNS server which address the name (for example collector.example.com) has. Slow here: the DNS "
    "server or the path to it.":
        "الكمبيوتر سأل سيرفر DNS عن عنوان الاسم (زي collector.example.com). لو البطء هنا: يبقى من سيرفر الـ DNS أو "
        "الطريق اللي بيوصله.",
    "Connecting": "فتح الاتصال",
    "The computer opened a connection to the server (TCP handshake). This takes one round trip, so slow here usually "
    "means a long or congested network path, or a lost packet.":
        "الكمبيوتر فتح اتصال مع السيرفر (TCP handshake). ده بياخد مشوار واحد رايح جاي، فالبطء هنا غالبًا معناه طريق "
        "طويل أو زحمة، أو packet ضاعت.",
    "Securing the connection": "تأمين الاتصال",
    "Client and server agreed on encryption keys (TLS handshake). Slow here: network round trips, or a busy server doing "
    "the cryptography.":
        "الكمبيوتر والسيرفر اتفقوا على مفاتيح التشفير (TLS handshake). لو البطء هنا: يبقى من مشاوير الشبكة، أو سيرفر "
        "مشغول وهو بيعمل التشفير.",
    "Waiting for the server": "انتظار رد السيرفر",
    "The request was sent and the computer waited for the first byte of the answer (time to first byte). Slow here: the "
    "server application or what it depends on (database, other services).":
        "الطلب اتبعت والكمبيوتر استنى أول byte من الرد (time to first byte). لو البطء هنا: يبقى من برنامج السيرفر أو "
        "الحاجات اللي بيعتمد عليها (قاعدة بيانات أو خدمات تانية).",
    "Downloading the answer": "تنزيل الرد",
    "From the first to the last byte of the answer. Slow here: a large answer, little bandwidth, or packet loss.":
        "من أول byte لآخر byte في الرد. لو البطء هنا: يبقى الرد كبير، أو سرعة النت قليلة، أو في packets بتضيع.",
    "Finding the server and connecting": "إيجاد السيرفر وفتح الاتصال",
    "The tool that recorded this measured both steps together, so they cannot be separated.":
        "الأداة اللي سجّلت ده قاست الخطوتين مع بعض، فمش هينفع نفصلهم.",
    "Finding the server or waiting for a free connection": "إيجاد السيرفر أو انتظار اتصال فاضي",
    "k6 measured both together ('blocked'), so they cannot be separated.":
        "أداة k6 قاست الاتنين مع بعض ('blocked')، فمش هينفع نفصلهم.",
    # technical names of the steps
    "DNS resolution": "إيجاد العنوان (DNS resolution)",
    "TCP connect": "فتح الاتصال (TCP connect)",
    "TLS handshake": "تأمين الاتصال (TLS handshake)",
    "Application response (to first byte)": "رد السيرفر (Application response)",
    "Response transfer": "تنزيل الرد (Response transfer)",
    "DNS resolution or TCP connect (source cannot separate them)": "إيجاد العنوان أو فتح الاتصال (المصدر مش بيفصلهم)",
    "DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)":
        "إيجاد العنوان أو انتظار اتصال (k6 'blocked'، ومش بيتفصلوا)",
    # results and marks
    "observed": "متقاسة",
    "not performed": "ماحصلتش",
    "not recorded": "مش متسجلة",
    "unknown": "مش معروف",
    "ambiguous": "مش واضح",
    "skipped": "ماحصلتش",
    "slow": "بطيئة",
    "none observed": "مفيش تأخير ظاهر",
    "What the marks mean": "العلامات معناها إيه",
    "The evidence does not contain both moments needed for this number. Stallmark never estimates it; the details say "
    "what to record next time.":
        "الملفات مافيهاش اللحظتين اللي محتاجينهم عشان الرقم ده. Stallmark مابيخمنش أبدًا، والتفاصيل بتقولك تسجّل إيه "
        "المرة الجاية.",
    "The evidence contradicts itself (for example packets missing from the capture), so no number is given.":
        "الملفات بتناقض بعضها (مثلاً في packets ناقصة من التسجيل)، فمابنديش رقم.",
    "The step did not happen, for example a reused connection needs no new DNS lookup or handshake.":
        "الخطوة ماحصلتش. مثلاً لو الاتصال مفتوح من قبل كده، مش محتاج DNS ولا handshake جديد.",
    "No source in this evidence records this step (for example TLS on plain HTTP).":
        "مفيش ملف من دول بيسجل الخطوة دي (زي TLS في HTTP العادي).",
    "Slower than the limit for this step (the limits are listed below the table).":
        "أبطأ من الحد المسموح للخطوة دي (الحدود مكتوبة تحت الجدول).",
    "The number is real, but it was joined to this request by name and order (for example a DNS answer matched by host "
    "name), not by an ID both sides share.":
        "الرقم حقيقي، بس اتربط بالطلب ده بالاسم والترتيب (زي رد DNS اتعرف باسم السيرفر)، مش برقم تعريف مشترك.",
    "Two sources measured this step and disagree; both numbers are in the details.":
        "مصدرين قاسوا الخطوة دي وطلعوا مختلفين. الرقمين موجودين في التفاصيل.",
    "The step finished with an error (for example the DNS server answered SERVFAIL); the time is real.":
        "الخطوة خلصت بخطأ (مثلاً سيرفر الـ DNS رد بـ SERVFAIL). الوقت نفسه حقيقي.",
    # learn
    "The five steps of a request": "الخمس خطوات بتوع أي طلب",
    "Opening a page looks like one action, but the computer does these steps in order. A delay in any of them feels the "
    "same to you.":
        "فتح صفحة بيبان كأنه حاجة واحدة، بس الكمبيوتر بيعمل الخطوات دي بالترتيب. والتأخير في أي واحدة فيهم بتحس بيه بنفس الشكل.",
    "How to record a file": "إزاي تسجّل ملف",
    "Packet capture": "تسجيل شبكة (Packet capture)",
    "Best choice: it sees the wire itself. Wireshark 5 or newer also writes down which program sent each packet.":
        "أحسن اختيار، لأنه شايف الشبكة نفسها. وWireshark 5 أو أحدث بيكتب كمان أنهي برنامج بعت كل packet.",
    "<ol><li>Open Wireshark and double-click the network you use (Wi-Fi or Ethernet).</li><li>Repeat the slow action.</li>"
    "<li>Press the red square, then File, Save As, and save a .pcapng file.</li></ol>":
        "<ol><li>افتح Wireshark واضغط مرتين على الشبكة اللي بتستخدمها (Wi-Fi أو Ethernet).</li><li>كرر الحاجة البطيئة.</li>"
        "<li>اضغط على المربع الأحمر، وبعدها File ثم Save As، واحفظ ملف نوعه pcapng.</li></ol>",
    "A capture can contain private traffic. Record only networks you are allowed to, and do not share the file.":
        "التسجيل ممكن يبقى فيه حاجات خاصة. سجّل بس الشبكات المسموحلك بيها، وماتبعتش الملف لحد.",
    "curl": "curl",
    "Good for testing one address.": "كويس لتجربة عنوان واحد.",
    "<p><code>curl -s -o out.txt -w \"%{json}\" https://example.com/ &gt; probe.json</code></p>":
        "<p><code>curl -s -o out.txt -w \"%{json}\" https://example.com/ &gt; probe.json</code></p>",
    "In a .bat file write %%{json}. Fill in \"Started at\" when you add the file.":
        "في ملف bat اكتب \u200e%%{json}\u200e. واملا خانة \"بدأ الساعة كام\" وانت بتضيف الملف.",
    "Browser HAR": "ملف HAR من المتصفح",
    "Good for a web page.": "كويس لصفحة ويب.",
    "<p>Developer tools (F12), Network, reload the page, then export as HAR.</p>":
        "<p>افتح Developer tools (F12)، وبعدها Network، واعمل تحديث للصفحة، وبعدها Export HAR.</p>",
    "Checked with HAR files written by Playwright with Chrome and by mitmproxy. A HAR can contain cookies: do not share it.":
        "اتجرّب على ملفات HAR من Playwright مع Chrome ومن mitmproxy. ملف HAR ممكن يبقى فيه cookies، فماتبعتوش لحد.",
    # details view
    "Each request, step by step": "كل طلب، خطوة خطوة",
    "step": "الخطوة",
    "result": "النتيجة",
    "what it means": "معناها إيه",
    "where the number came from": "الرقم جه منين",
    "start:": "البداية:",
    "end:": "النهاية:",
    "How to get this next time:": "عشان تجيبه المرة الجاية:",
    "Every number is the time between two moments in your evidence; the file and line (and packet frame number for "
    "captures) of both moments are shown above.":
        "كل رقم هو الوقت بين لحظتين في ملفاتك. والملف والسطر بتوع اللحظتين (ورقم الـ packet في تسجيلات الشبكة) مكتوبين فوق.",
    "Where did the delay start?": "التأخير بدأ فين؟",
    "No requests in this scope.": "مفيش طلبات في الاختيار ده.",
    "Observed durations only; no root cause is claimed.": "دي أوقات متقاسة بس، من غير ما نقول السبب الأصلي.",
    "Markdown report": "التقرير (Markdown)",
    "Across all requests": "كل الطلبات مع بعض",
    "Delay starts in:": "التأخير بيبدأ في:",
    "phase": "الخطوة",
    "median ms": "الوسيط (ms)",
    "p95 ms": "p95 (ms)",
    "max ms": "الأكبر (ms)",
    "slowest": "الأبطأ",
    "Phase durations": "وقت كل خطوة",
    "request": "الطلب",
    "delay starts in": "التأخير بيبدأ في",
    "source:": "المصدر:",
    "~ joined by inference · ! sources disagree · skipped = phase did not happen · - = no source records it · unknown = "
    "evidence missing (never estimated)":
        "~ اتربطت بالاستنتاج · ! المصادر مختلفة · ماحصلتش = الخطوة ماتعملتش · - = مفيش مصدر بيسجلها · مش معروف = الدليل "
        "ناقص (ومابنخمنش)",
    "{n} evidence rows": "صفوف الدليل: {n}",
    "offset": "بعد البداية بـ",
    "timestamp": "الوقت",
    "event": "الحدث",
    "source": "المصدر",
    "joined via": "اتربط عن طريق",
    "detail": "تفاصيل",
    "out of order": "مش بالترتيب",
    "Ambiguities and data quality": "الحاجات اللي مش واضحة وجودة البيانات",
    "Not joined": "ماتربطش بطلب",
    "Candidates (hint only): {requests}.": "طلبات محتملة (تلميح بس): {requests}.",
    "How to join it next time:": "عشان يتربط المرة الجاية:",
    "{request}: {phase} is {status}": "{request}: {phase} {status}",
    "Duplicate ignored: {source} repeats {kept}": "سطر متكرر اتجاهلناه: {source} هو نفسه {kept}",
    "Clock offset: {observer} is {ms} vs {reference} ({n} shared edges). Durations are unaffected.":
        "فرق ساعات: {observer} فرقها {ms} عن {reference} (لحظات مشتركة: {n}). ده مابيأثرش على الأوقات المتقاسة.",
    "Evidence caveat": "ملحوظة على الدليل",
    "Events that arrived out of order:": "أحداث وصلت مش بالترتيب:",
    "Rejected lines:": "سطور اترفضت:",
    "Claims (not evidence)": "كلام ناس (مش دليل)",
    # after an upload, and refusals
    "Files read: {ok} of {n}": "ملفات اتقرت: {ok} من {n}",
    "file": "الملف",
    "detected as": "نوعه",
    "{events} events, {claims} claims": "أحداث: {events}، كلام ناس: {claims}",
    "{duplicates} duplicates ignored, {rejects} rejected": "متكرر اتجاهلناه: {duplicates}، مرفوض: {rejects}",
    "rejected": "اترفض",
    "Could not analyse:": "ماقدرناش نحلل:",
    "Open {scope}": "افتح {scope}",
    "Refused": "الطلب اترفض",
    "The request came from another site.": "الطلب جاي من موقع تاني.",
    "The file is too large": "الملف كبير زيادة",
    "It is {size} and the limit is {limit}. Record a shorter capture, or start the viewer with a higher --max-upload-mb.":
        "حجمه {size} والحد {limit}. سجّل وقت أقصر، أو شغّل البرنامج برقم أكبر في \u200e--max-upload-mb\u200e.",
    "Please try again": "جرّب تاني",
    "Reload the page and press the button again.": "اعمل تحديث للصفحة واضغط الزرار تاني.",
    "Reload the page and add the file again.": "اعمل تحديث للصفحة وضيف الملف تاني.",
    "Something is missing": "في حاجة ناقصة",
    "Choose at least one file, and fill in the place and the service.": "اختار ملف واحد على الأقل، واكتب المكان والخدمة.",
    "The upload could not be read": "ماقدرناش نقرا الملف المرفوع",
    "The file could not be added": "ماقدرناش نضيف الملف",
    "No example here": "المثال مش موجود هنا",
    "The example files are only in the project folder.": "ملفات المثال موجودة في فولدر المشروع بس.",
    # comparing two days
    "Compare a good day with a slow one": "قارن يوم كويس بيوم بطيء",
    "If the same step was fast on the good day, you know what changed. Days are counted in UTC.":
        "لو نفس الخطوة كانت سريعة في اليوم الكويس، يبقى عرفت إيه اللي اتغير. الأيام محسوبة بتوقيت UTC.",
    "You need recordings from two different days. Add the second one, then come back here.":
        "محتاج تسجيلات من يومين مختلفين. ضيف التسجيل التاني، وبعدها ارجع هنا.",
    "Good day": "اليوم الكويس",
    "Slow day": "اليوم البطيء",
    "Choose two different days.": "اختار يومين مختلفين.",
    "The step that grew most is \"{step}\": from {good} to {slow}.": "أكتر خطوة زادت هي \"{step}\": من {good} لـ {slow}.",
    "slower than the good day": "زيادة عن اليوم الكويس",
    "No step was clearly slower than on the good day.": "مفيش خطوة أبطأ بشكل واضح من اليوم الكويس.",
    "No step was measured on both days, so they cannot be compared.": "مفيش خطوة اتقاست في اليومين، فمش هينفع نقارنهم.",
    "These are medians (the middle value), over {good} requests on the good day and {slow} on the slow day.":
        "الأرقام دي وسيط (القيمة اللي في النص). عدد الطلبات في اليوم الكويس {good}، وفي اليوم البطيء {slow}.",
    "Some steps were measured only a few times, so the difference may be chance.":
        "في خطوات اتقاست مرات قليلة، فالفرق ممكن يكون صدفة.",
    "The two days are from different places or services, so other things may differ too.":
        "اليومين من أماكن أو خدمات مختلفة، فممكن يكون في حاجات تانية مختلفة.",
    "This shows what changed, not why it changed.": "ده بيوريك إيه اللي اتغير، مش ليه اتغير.",
    "Every step on both days": "كل خطوة في اليومين",
    "Slower": "أبطأ",
    "Faster": "أسرع",
    "About the same": "تقريبًا زي بعض",
    "Measured on one day only": "اتقاست في يوم واحد بس",
    "not measured": "ماتقاستش",
    "{day}, {n} measured": "{day}، اتقاست {n} مرة",
    "A step counts as slower or faster when its median moved by at least {ms} and {percent}.":
        "بنقول على الخطوة أبطأ أو أسرع لما الوسيط يتغير {ms} على الأقل و{percent} على الأقل.",
    # findings (nir/timeline.py)
    "Observed delay starts in {phase}: {ms} (threshold {limit}), from {t0} [{ref0}] to {t1} [{ref1}]":
        "التأخير الظاهر بيبدأ في {phase}: {ms} (الحد {limit})، من {t0} [{ref0}] لحد {t1} [{ref1}]",
    ", source {source}": "، المصدر {source}",
    "Part of this evidence was joined by inference, not by an identifier:": "جزء من الدليل ده اتربط بالاستنتاج، مش برقم تعريف:",
    "Note: {text}.": "ملحوظة: {text}.",
    "An earlier phase is {phases}, so the delay could have started before this point.":
        "في خطوة قبلها حالتها {phases}، فممكن التأخير يكون بدأ قبل النقطة دي.",
    "No measured phase exceeded its threshold, but {phases}. A delay there cannot be ruled out.":
        "مفيش خطوة متقاسة عدّت الحد، بس {phases}. وممكن يكون فيها تأخير.",
    "{phase} is {status} ({reason})": "{phase} {status} ({reason})",
    "No phase exceeded its threshold.": "مفيش خطوة عدّت الحد بتاعها.",
    "sources disagree: {values}": "المصادر مختلفة: {values}",
    "{source} says {status}": "{source} بيقول {status}",
    "source marked phase as skipped": "المصدر كاتب إن الخطوة ماحصلتش",
    "the server refused the connection after {ms}": "السيرفر رفض الاتصال بعد {ms}",
    "no reply: the computer tried {n} times over {ms} and nothing answered":
        "مفيش رد: الكمبيوتر حاول {n} مرات خلال {ms} ومحدش رد",
    "{host} refused the connection.": "{host} رفض الاتصال.",
    "{host} never answered.": "{host} ماردش خالص.",
    "In plain words: the computer at that address is on and it answered, but it said no. Usually the service is not running, "
    "the port number is wrong, or a firewall rejects you.":
        "يعني الجهاز اللي على العنوان ده شغال ورد عليك، بس قال لأ. غالباً الخدمة نفسها واقفة، أو رقم الـ port غلط، أو firewall "
        "بيرفضك.",
    "Check first: is the service running on the server, and is the port right?":
        "اتأكد الأول: الخدمة شغالة على السيرفر؟ ورقم الـ port صح؟",
    "In plain words: {failure}. Usually the server is off, the address is wrong, or a firewall drops the packets without a "
    "word.":
        "يعني {failure}. غالباً السيرفر مقفول، أو العنوان غلط، أو firewall بيرمي الـ packets من غير ما يقول.",
    "Check first: do other sites open? If they do, the problem is on the way to this server or at the server.":
        "اتأكد الأول: المواقع التانية بتفتح؟ لو بتفتح، يبقى المشكلة في الطريق للسيرفر ده أو عند السيرفر نفسه.",
    "It happened {n} times on port {port}, from {first} to {last} UTC.":
        "ده حصل {n} مرة على port رقم {port}، من {first} لحد {last} بتوقيت UTC.",
    "Other connections that never opened, to another server or port, or in another way: {n}.":
        "اتصالات تانية مافتحتش، لسيرفر أو port تاني أو بطريقة تانية: {n}.",
    "The most repeated:": "أكتر واحد اتكرر:",
    "Connections that never opened: {n} of {total}. No other step was slow.":
        "اتصالات مافتحتش خالص: {n} من {total}. ومفيش خطوة تانية كانت بطيئة.",
    "Connections that never opened: {n} of {total}.":
        "اتصالات مافتحتش خالص: {n} من {total}.",
    # connections that carried no request
    "Not the cause: a connection to {host} was slow ({step}, {ms}), but no request was sent on it, and a request to "
    "the same server got its answer without waiting for it.":
        "مش هو السبب: اتصال بـ {host} كان بطيء ({step}، {ms})، بس مفيش طلب اتبعت عليه، وطلب تاني لنفس السيرفر وصله الرد من "
        "غير ما يستناه.",
    "No request was sent on this connection.": "مفيش طلب اتبعت على الاتصال ده.",
    "Connections like this one: {n}.": "اتصالات زي ده: {n}.",
    "The slowest step was {where}: {ms}, on a connection that carried no request.":
        "أبطأ خطوة كانت {where}: {ms}، على اتصال مفيش طلب اتبعت عليه.",
    "The recording cannot show whether you waited for it. If a page did not open, start here. If every page opened, the "
    "browser probably kept this connection in reserve.":
        "التسجيل مايقدرش يبيّن إذا كنت استنيته ولا لأ. لو في صفحة مافتحتش، ابدأ من هنا. لو كل الصفحات فتحت، يبقى غالبًا المتصفح "
        "كان سايب الاتصال ده احتياطي.",
    "In the requests themselves, no measured step was slower than its limit.":
        "في الطلبات نفسها، مفيش خطوة اتقاست كانت أبطأ من الحد بتاعها.",
    "Also slow: {step} to {host}, {ms}, on a connection that carried no request.":
        "كان بطيء كمان: {step} لـ {host}، {ms}، على اتصال مفيش طلب اتبعت عليه.",
    # repeated failures, one line for each server
    "Refused {n} times": "رفض الاتصال {n} مرة",
    "Never answered, {n} times": "ماردش خالص، {n} مرة",
    "{where}: {what}, from {first} to {last} UTC.": "{where}: {what}، من {first} لحد {last} بتوقيت UTC.",
    "Connections to this server that did open in between: {n}. So it failed only some of the time.":
        "اتصالات فتحت عادي مع نفس السيرفر في الوقت ده: {n}. يعني المشكلة كانت بتيجي وتروح.",
    "A server that failed again and again has one line, marked with how many times. Its bar is the longest of them.":
        "السيرفر اللي فشل كذا مرة ليه سطر واحد مكتوب عليه عدد المرات، والشريط بتاعه هو أطول مرة فيهم.",
    "first time (UTC)": "أول مرة (UTC)",
    "last time (UTC)": "آخر مرة (UTC)",
    "time (UTC)": "الوقت (UTC)",
    "When each one happened": "كل مرة حصلت إمتى",
    "{n} here": "هنا {n}",
    "Show every one of them": "ورّيني كل مرة لوحدها",
    "Showing the first {shown} of {total}. \"More details\" lists all of them.":
        "دول أول {shown} من {total}. صفحة \"تفاصيل أكتر\" فيها الكل.",
    "Below is the longest of them, step by step.": "تحت هتلاقي أطول مرة فيهم، خطوة خطوة.",
    "Connections that never opened: {n}. For example {host}: {failure}.":
        "اتصالات مافتحتش خالص: {n}. مثلاً {host}: {failure}.",
    "Not reached": "ماوصلناش لها",
    "The connection never opened, so this request did not get this far.": "الاتصال مافتحش أصلاً، فالطلب ماوصلش للخطوة دي.",
    "lookup failed: {rcode}": "البحث عن العنوان فشل: {rcode}",
    "lookup failed: {rcode} after {ms}": "البحث عن العنوان فشل: {rcode} بعد {ms}",
    # reasons (nir/hints.py)
    "start": "بداية",
    "end": "نهاية",
    "start or end": "بداية أو نهاية",
    "marked skipped ({skips}) but also has edges ({edges})": "مكتوب إنها ماحصلتش ({skips}) بس ليها لحظات متسجلة ({edges})",
    "{n_start} distinct start and {n_end} distinct end events ({refs}); refusing to pick one":
        "في أكتر من لحظة: بدايات {n_start} ونهايات {n_end} ({refs})، ومش هنختار واحدة من عندنا",
    "no {phase} {missing} event": "مفيش {missing} متسجلة لـ {phase}",
    "end ({end}) precedes start ({start})": "النهاية ({end}) قبل البداية ({start})",
    "capture incomplete: {gaps}": "التسجيل ناقص: {gaps}",
    "no {phase} events at all": "مفيش أي حدث متسجل لـ {phase}",
    "sources contradict: {detail}": "المصادر بتناقض بعضها: {detail}",
    "conn_id {conn} is shared by several requests (connection reuse); cannot tell which one":
        "الاتصال {conn} مستخدم في كذا طلب، ومش عارفين ده تبع أنهي واحد",
    "conn_id {conn} is not bound to any request_id": "الاتصال {conn} مش مربوط بأي طلب",
    "event carries no request_id or conn_id": "الحدث مافيهوش رقم طلب (request_id) ولا رقم اتصال (conn_id)",
    # hints (nir/hints.py)
    "The traffic is HTTPS and the capture has no session keys: record again with SSLKEYLOGFILE set in the client and pass "
    "the file with --tls-keylog.":
        "الحركة دي HTTPS والتسجيل مافيهوش مفاتيح: سجّل تاني و SSLKEYLOGFILE متظبط على الجهاز، وضيف ملف المفاتيح مع "
        "التسجيل.",
    "This connection is HTTP/3 and the capture has no session keys: record again with SSLKEYLOGFILE set "
    "in the browser, and add that file together with the capture. App-side events (OpenTelemetry spans, "
    "server logs) also give this number.":
        "الاتصال ده HTTP/3 والتسجيل مفيهوش مفاتيح الجلسة: سجّل تاني و SSLKEYLOGFILE متظبط في المتصفح، وضيف ملف المفاتيح مع "
        "التسجيل في نفس المرة. أحداث من جوه البرنامج (OpenTelemetry أو سجلات السيرفر) بتدي الرقم ده برضه.",
    "The key file has no keys for this connection: it was probably opened by another program or browser window, or "
    "before the keys were being saved. Close that window, then open the page only in the window that saves the keys.":
        "ملف المفاتيح مافيهوش مفاتيح الاتصال ده: غالبًا فتحه برنامج تاني أو شباك متصفح تاني، أو اتفتح قبل ما المفاتيح تبدأ "
        "تتحفظ. اقفل الشباك ده، وافتح الصفحة بس في الشباك اللي بيحفظ المفاتيح.",
    "The key file has the keys for this connection, but the request could not be read: some packets are probably "
    "missing from the capture. Record again, and start the recording before you open the page.":
        "ملف المفاتيح فيه مفاتيح الاتصال ده، بس ماقدرناش نقرا الطلب: غالبًا فيه packets ناقصة من التسجيل. سجّل تاني، وابدأ "
        "التسجيل قبل ما تفتح الصفحة.",
    "No request was sent on this connection during the recording, so there is nothing to measure: browsers often open a "
    "spare connection and never use it. Look at the other requests to the same site.":
        "مفيش أي طلب اتبعت على الاتصال ده وقت التسجيل، فمفيش حاجة تتقاس: المتصفحات كتير بتفتح اتصال احتياطي ومابتستخدموش. بص على "
        "الطلبات التانية لنفس الموقع.",
    "This tool times DNS together with another step and one of its two moments is missing: re-export the tool's full "
    "output for this request, or add a packet capture to time DNS and TCP separately.":
        "الأداة دي بتقيس DNS مع خطوة تانية، وفي لحظة من الاتنين ناقصة: طلّع ناتج الأداة كامل للطلب ده، أو ضيف تسجيل شبكة "
        "عشان نقيس DNS و TCP كل واحد لوحده.",
    "One source says this phase did not happen and also timed it: fix the source so a reused connection is not timed again, "
    "or import only one of the files.":
        "مصدر بيقول إن الخطوة ماحصلتش وفي نفس الوقت قاسها: صلّح المصدر عشان مايقيسش اتصال مفتوح من قبل كده، أو ضيف ملف "
        "واحد بس من الملفات.",
    "More than one start or end was recorded: give every request its own request_id at the source, or import one source per "
    "request so edges are not mixed.":
        "اتسجل أكتر من بداية أو نهاية: ادّي كل طلب رقم request_id خاص بيه من المصدر، أو ضيف مصدر واحد لكل طلب عشان "
        "اللحظات ماتتلخبطش.",
    "The end is earlier than the start: synchronise the clocks (NTP) of the machines involved, or take both edges from the "
    "same source.":
        "النهاية قبل البداية: ظبّط ساعات الأجهزة على بعض (NTP)، أو خد اللحظتين من نفس المصدر.",
    "Packets were missing from the capture: record again on a less busy host, with a larger capture buffer and no capture "
    "filter.":
        "في packets ناقصة من التسجيل: سجّل تاني على جهاز أقل ضغط، وبـ capture buffer أكبر، ومن غير capture filter.",
    "Two sources disagree on whether this phase happened: check that both files describe the same request and time window.":
        "مصدرين مختلفين على إن الخطوة دي حصلت أصلاً: اتأكد إن الملفين بيتكلموا عن نفس الطلب ونفس الفترة.",
    "Send a unique request_id (for example an X-Request-ID header) with every request so events on a reused connection can "
    "be told apart.":
        "ابعت رقم مختلف مع كل طلب (زي header اسمه X-Request-ID) عشان نعرف نفرّق بين الطلبات اللي على نفس الاتصال.",
    "Record at least one event that carries both the request_id and this conn_id.":
        "سجّل حدث واحد على الأقل فيه رقم الطلب (request_id) ورقم الاتصال ده (conn_id) مع بعض.",
    "Add a request_id or conn_id to this source's events, or capture the DNS packets instead (resolver logs usually carry "
    "neither).":
        "ضيف request_id أو conn_id لأحداث المصدر ده، أو سجّل الـ DNS packets نفسها (logs سيرفر الـ DNS غالبًا مافيهاش الاتنين).",
    "Start the capture before the client looks the name up, or also import a client or resolver source that records the "
    "lookup (curl --write-out, a resolver log).":
        "ابدأ التسجيل قبل ما الجهاز يسأل عن العنوان، أو ضيف كمان مصدر بيسجل السؤال ده (curl أو log من سيرفر الـ DNS).",
    "Start the capture before the client connects so the SYN and SYN-ACK are recorded, or import a client source (curl, "
    "HAR) that times the connection.":
        "ابدأ التسجيل قبل ما الجهاز يفتح الاتصال عشان SYN و SYN-ACK يتسجلوا، أو ضيف مصدر من الجهاز بيقيس الاتصال (curl أو HAR).",
    "No source saw a TLS handshake: for HTTPS, start the capture before the connection opens; for plain HTTP nothing is "
    "missing.":
        "مفيش مصدر شاف TLS handshake: لو HTTPS، ابدأ التسجيل قبل ما الاتصال يتفتح. ولو HTTP عادي، يبقى مفيش حاجة ناقصة.",
    "Import a source that sees requests and responses: a capture of the HTTP traffic (for HTTPS, record with SSLKEYLOGFILE "
    "set in the client and pass the file with --tls-keylog), a proxy HAR, curl --write-out output or server events.":
        "ضيف مصدر شايف الطلبات والردود: تسجيل لحركة HTTP (ولو HTTPS، سجّل و SSLKEYLOGFILE متظبط على الجهاز وضيف ملف "
        "المفاتيح)، أو HAR من proxy، أو ناتج curl، أو أحداث من السيرفر.",
    "No source marks when the response finished: a capture of the HTTP traffic (for HTTPS, record with SSLKEYLOGFILE set in "
    "the client and pass the file with --tls-keylog), a HAR or curl output provides it.":
        "مفيش مصدر بيقول الرد خلص إمتى: هتلاقيها في تسجيل لحركة HTTP (ولو HTTPS، سجّل و SSLKEYLOGFILE متظبط على الجهاز "
        "وضيف ملف المفاتيح)، أو في HAR أو ناتج curl.",
    "Start the capture before the client sends the DNS query, or import the resolver or client log that records when the "
    "lookup began.":
        "ابدأ التسجيل قبل ما الجهاز يبعت سؤال الـ DNS، أو ضيف log من سيرفر الـ DNS أو الجهاز فيه وقت بداية السؤال.",
    "No DNS answer was seen: capture on the path to the resolver, or import its log, and check whether the lookup timed out.":
        "ماظهرش رد DNS: سجّل على الطريق اللي بيوصل لسيرفر الـ DNS، أو ضيف الـ log بتاعه، وشوف لو السؤال وقته خلص من غير رد.",
    "The capture began after the connection opened (no SYN): start it before the client connects.":
        "التسجيل بدأ بعد ما الاتصال اتفتح (مفيش SYN): ابدأه قبل ما الجهاز يفتح الاتصال.",
    "No SYN-ACK was seen: the server may not have answered, or the capture missed it; capture both directions of the path.":
        "ماظهرش SYN-ACK: ممكن السيرفر ماردش، أو التسجيل فاته الرد. سجّل الاتجاهين.",
    "The capture missed the ClientHello: start it before the TLS connection opens.":
        "التسجيل فاته الـ ClientHello: ابدأه قبل ما اتصال TLS يتفتح.",
    "The end of the TLS handshake is not visible: keep capturing until the handshake finishes (for QUIC, until the client's "
    "first 1-RTT packet).":
        "نهاية الـ TLS handshake مش ظاهرة: كمّل تسجيل لحد ما يخلص (وفي QUIC، لحد أول 1-RTT packet من الجهاز).",
    "The request was not seen: capture on the client's side of the connection or import the client's own timings.":
        "الطلب نفسه ماظهرش: سجّل من ناحية الجهاز اللي بيبعت، أو ضيف الأوقات اللي الجهاز نفسه قاسها.",
    "No response data followed the request: keep capturing until the response arrives (for HTTPS, record with SSLKEYLOGFILE "
    "set in the client and pass the file with --tls-keylog).":
        "مفيش رد ظهر بعد الطلب: كمّل تسجيل لحد ما الرد يوصل (ولو HTTPS، سجّل و SSLKEYLOGFILE متظبط على الجهاز وضيف ملف المفاتيح).",
    "The first response byte was not seen: keep capturing until the response arrives (for HTTPS, record with SSLKEYLOGFILE "
    "set in the client and pass the file with --tls-keylog).":
        "أول byte من الرد ماظهرش: كمّل تسجيل لحد ما الرد يوصل (ولو HTTPS، سجّل و SSLKEYLOGFILE متظبط على الجهاز وضيف ملف المفاتيح).",
    "The end of the response was not seen: keep capturing until it completes, the capture may have been cut off (for HTTPS, "
    "record with SSLKEYLOGFILE set in the client and pass the file with --tls-keylog).":
        "نهاية الرد ماظهرتش: كمّل تسجيل لحد ما يخلص، ممكن التسجيل اتقطع في النص (ولو HTTPS، سجّل و SSLKEYLOGFILE متظبط على "
        "الجهاز وضيف ملف المفاتيح).",
    # is the internet itself weak? (from a recording)
    "Is the internet itself weak?": "النت نفسه ضعيف؟",
    "The internet connection itself looks weak in this recording, not one server.":
        "النت نفسه باين إنه ضعيف في التسجيل ده، مش سيرفر واحد.",
    "All {n} outside servers were slow to reach: even the fastest round trip took {ms}. If all of them are in far countries, "
    "that can be normal.":
        "كل السيرفرات اللي برّه ({n}) كان الوصول ليها بطيء: حتى أسرع مشوار رايح جاي خد {ms}. لو كلهم في بلاد بعيدة، ده ممكن يبقى طبيعي.",
    "{percent} of the data was lost and had to be sent again, and it happened with many servers.":
        "{percent} من البيانات ضاعت واتبعتت تاني، وده حصل مع سيرفرات كتير.",
    "The time to reach the same server kept jumping, which is what a busy line looks like.":
        "وقت الوصول لنفس السيرفر كان بينط ويزيد وينقص، وده شكل الخط الزحمة.",
    "A DNS server inside your own network ({address}) answered in {ms}, so the way to it was quick at least once.":
        "سيرفر DNS جوه شبكتك ({address}) رد في {ms}، يعني الطريق ليه كان سريع مرة على الأقل.",
    "All traffic shares the first part of the way: Wi-Fi or cable, then the router, then the internet provider. A recording "
    "cannot tell which of them it was; the check below can, if the problem is still there.":
        "كل حاجة بتعدّي على أول الطريق ده: الواي فاي أو الكابل، وبعده الراوتر، وبعده شركة النت. التسجيل مايقدرش يحدد مين فيهم. "
        "الفحص اللي تحت يقدر، لو المشكلة لسه موجودة.",
    "The internet connection itself looks fine. The trouble is only with: {servers}.":
        "النت نفسه باين إنه كويس. المشكلة مع دول بس: {servers}.",
    "Other servers answered quickly over the same line at the same time, so the slow part is that server or the way to it.":
        "سيرفرات تانية ردت بسرعة على نفس الخط في نفس التسجيل، يبقى البطء من السيرفر ده أو الطريق اللي بيوصله.",
    "The internet connection itself looks fine in this recording.": "النت نفسه باين إنه كويس في التسجيل ده.",
    "There was too little traffic to also judge lost data.": "البيانات كانت قليلة، فمش هينفع نحكم كمان على البيانات الضايعة.",
    "This recording cannot tell: every server in it is on this computer or inside its own network.":
        "التسجيل ده مايقدرش يحدد: كل السيرفرات اللي فيه على الكمبيوتر نفسه أو جوه نفس الشبكة.",
    "This recording cannot tell: it reaches too few outside servers.":
        "التسجيل ده مايقدرش يحدد: السيرفرات اللي برّه فيه قليلة.",
    "Next time, open a few different websites while you record.": "المرة الجاية، افتح كام موقع مختلف وانت بتسجّل.",
    "fastest round trip to a server": "أسرع مشوار رايح جاي لسيرفر",
    "of the data was sent again (healthy: under 1%)": "من البيانات اتبعتت تاني (الطبيعي أقل من 1%)",
    "in the fastest second: your line can do at least this": "في أسرع ثانية: يعني الخط بتاعك يقدر على كده على الأقل",
    "Every server": "كل السيرفرات",
    "server": "السيرفر",
    "fastest round trip": "أسرع مشوار",
    "typical round trip": "المشوار المعتاد",
    "data sent again": "بيانات اتبعتت تاني",
    "Slow to reach means over {ms}. Lost data is counted for TCP; HTTP/3 hides it.":
        "بطيء يعني أكتر من {ms}. البيانات الضايعة بتتحسب في TCP بس، لأن HTTP/3 بيخبّيها.",
    "It tells the router from the internet provider.": "بيفرّق بين الراوتر وشركة النت.",
    # the live check
    "Check internet": "افحص النت",
    "Check my internet now": "افحص النت دلوقتي",
    "Testing the connection": "بنفحص النت",
    "This takes about 15 seconds.": "هياخد حوالي 15 ثانية.",
    "Is it the router or the internet provider?": "المشكلة من الراوتر ولا من شركة النت؟",
    "Press the button while the internet feels slow. {seconds} seconds later you know which part is slow. No commands, no "
    "administrator rights.":
        "اضغط الزرار والنت بطيء. بعد {seconds} ثانية هتعرف أنهي جزء هو البطيء. من غير أوامر ومن غير صلاحيات Administrator.",
    "It sends small ping messages to your router and to {others}. Nothing about you or your files is sent, and nothing is "
    "sent before you press.":
        "بيبعت رسايل ping صغيرة للراوتر بتاعك ولـ {others}. مفيش حاجة عنك أو عن ملفاتك بتتبعت، ومفيش حاجة بتتبعت قبل ما تضغط.",
    "Your internet connection is fine right now.": "النت بتاعك كويس دلوقتي.",
    "If one website is still slow, the reason is most likely that website. If the slowness comes and goes, run this again "
    "while it is slow.":
        "لو في موقع واحد لسه بطيء، يبقى السبب غالبًا الموقع نفسه. ولو البطء بييجي ويروح، شغّل الفحص تاني والنت بطيء.",
    "The problem is between this computer and the router.": "المشكلة بين الكمبيوتر ده والراوتر.",
    "That is the Wi-Fi, the cable, or the router itself, not the internet provider. Move closer to the router or use a cable, "
    "then run this again. If it is still slow with a cable, restart the router.":
        "يعني الواي فاي أو الكابل أو الراوتر نفسه، مش شركة النت. قرّب من الراوتر أو استخدم كابل، وشغّل الفحص تاني. لو لسه "
        "بطيء بالكابل، اقفل الراوتر وافتحه.",
    "Your router is fine. The slow part is beyond it.": "الراوتر بتاعك كويس. البطء بعده.",
    "That usually means the internet provider's line. Run it again at another time, and stop big downloads first: a full line "
    "looks the same. If it stays like this, show the provider these numbers.":
        "ده غالبًا معناه خط شركة النت. شغّل الفحص تاني في وقت مختلف، ووقف أي تحميل كبير الأول، لأن الخط المليان بيبان بنفس "
        "الشكل. لو فضل كده، ورّي الشركة الأرقام دي.",
    "Both parts are slow: the way to the router, and the way beyond it.": "الجزئين بطيئين: الطريق للراوتر، والطريق اللي بعده.",
    "Start with the near part: move closer to the router or use a cable, then run this again to see what is left.":
        "ابدأ بالجزء القريب: قرّب من الراوتر أو استخدم كابل، وشغّل الفحص تاني عشان تشوف فاضل إيه.",
    "Your router answers, but nothing beyond it does.": "الراوتر بيرد، بس مفيش حاجة بعده بترد.",
    "The internet line looks down. If websites still open, a firewall is blocking this test and it cannot tell.":
        "خط النت باين إنه مقطوع. لو المواقع لسه بتفتح، يبقى في firewall مانع الفحص، ومش هيقدر يحدد.",
    "Something is slow, but it cannot tell which part.": "في حاجة بطيئة، بس مش قادر أحدد أنهي جزء.",
    "Your router does not answer tests, so its part cannot be measured alone. Use a cable instead of Wi-Fi and run this again: "
    "if it becomes fast, it was the Wi-Fi.":
        "الراوتر بتاعك مش بيرد على الفحص، فمش هينفع نقيس الجزء بتاعه لوحده. استخدم كابل بدل الواي فاي وشغّل الفحص تاني: لو بقى "
        "سريع، يبقى كان الواي فاي.",
    "Nothing answered, not even the router.": "مفيش حاجة ردت، ولا حتى الراوتر.",
    "Check that Wi-Fi or the cable is connected. If websites still open, a firewall is blocking this test and it cannot tell.":
        "اتأكد إن الواي فاي أو الكابل متوصل. لو المواقع لسه بتفتح، يبقى في firewall مانع الفحص، ومش هيقدر يحدد.",
    "Your connection right now": "النت بتاعك دلوقتي",
    "A VPN is on. Everything beyond the router passes through it, so it may be the slow part: turn it off and run this again.":
        "في VPN شغال. كل حاجة بعد الراوتر بتعدّي عليه، فممكن يكون هو البطيء: اقفله وشغّل الفحص تاني.",
    "Your router (over Wi-Fi)": "الراوتر بتاعك (بالواي فاي)",
    "Your router": "الراوتر بتاعك",
    "no answer": "ماردش",
    "who was asked": "سألنا مين",
    "typical answer time": "وقت الرد المعتاد",
    "slowest tenth": "أبطأ 10%",
    "Measured at {when}. It describes your connection at that moment, not on the day of a recording. The times to outside "
    "servers include the way to the router.":
        "اتقاس الساعة {when}. ده بيوصف النت في اللحظة دي، مش يوم ما التسجيل اتعمل. وأوقات السيرفرات اللي برّه محسوب فيها "
        "الطريق للراوتر.",
    "A check is already running. Wait until it finishes.": "في فحص شغال دلوقتي. استنى لما يخلص.",
    # which program made the request
    "Program:": "البرنامج:",
    "Program: unknown": "البرنامج: مش معروف",
    "The program that made this request: {program}.": "البرنامج اللي عمل الطلب ده: {program}.",
    "To know the program next time:": "عشان تعرف البرنامج المرة الجاية:",
    "This recording does not say which program sent each packet.": "التسجيل ده مش مكتوب فيه أنهي برنامج بعت كل packet.",
    "Record again with Wireshark 5 or newer and save the file as pcapng: it writes the names down by itself. If they are "
    "still missing, open Capture, Options, Output in Wireshark and choose \"Record process IDs and names\". Names cannot "
    "be added to an old recording.":
        "سجّل تاني بـ Wireshark 5 أو أحدث واحفظ الملف pcapng: هو بيكتب الأسماء لوحده. لو لسه مش موجودة، افتح في Wireshark: "
        "Capture وبعدها Options وبعدها Output، واختار \"Record process IDs and names\". مينفعش نضيف الأسماء لتسجيل قديم.",
    "The recording names programs, but none for this connection. Wireshark can only see the name while the "
    "connection is open, so very short ones can be missed. It also cannot name a program on another computer.":
        "التسجيل فيه أسماء برامج، بس مفيش اسم للاتصال ده. Wireshark بيشوف الاسم والاتصال مفتوح بس، فالاتصالات القصيرة جدًا "
        "ممكن تفوته. وكمان مينفعش يعرف اسم برنامج على كمبيوتر تاني.",
    "Repeat the slow action while recording on the computer that makes the request.":
        "كرّر الحاجة البطيئة وانت بتسجّل على الكمبيوتر اللي بيعمل الطلب.",
    "The Wireshark on this computer is older than version 5, so it cannot read program names.":
        "الـ Wireshark اللي على الكمبيوتر ده أقدم من نسخة 5، فمش بيعرف يقرا أسماء البرامج.",
    "Install Wireshark 5 or newer, then record again.": "نزّل Wireshark 5 أو أحدث، وبعدين سجّل تاني.",
    "Both ends of this connection are on the same computer and only one program was seen, so it could be the one "
    "that asked or the one that answered.":
        "طرفين الاتصال ده على نفس الكمبيوتر، وظهر برنامج واحد بس، فممكن يكون هو اللي سأل أو هو اللي رد.",
    "Record again: a longer connection gives Wireshark time to see both programs.":
        "سجّل تاني: الاتصال الأطول بيدّي Wireshark وقت يشوف البرنامجين.",
    "This looks like a recording made on the server: {program} answered here. The program that made the request is on "
    "the other computer.":
        "واضح إن التسجيل ده اتعمل على السيرفر: {program} هو اللي رد هنا. البرنامج اللي عمل الطلب على الكمبيوتر التاني.",
    "Record on the computer that makes the request.": "سجّل على الكمبيوتر اللي بيعمل الطلب.",
    "This recording was added before {name} could read program names.":
        "التسجيل ده اتضاف قبل ما {name} يعرف يقرا أسماء البرامج.",
    "Add the same file again.": "ضيف نفس الملف تاني.",
    "This kind of file does not name the program. A HAR or curl file comes from the program that wrote it.":
        "النوع ده من الملفات مش بيكتب اسم البرنامج. ملف HAR أو curl بيبقى جاي من البرنامج اللي كتبه.",
    "Add a Wireshark 5 recording (pcapng) of the same request.": "ضيف تسجيل Wireshark 5 (pcapng) لنفس الطلب.",
    # network travel or the server's own work (nir/waiting.py)
    "How we know, and what could be wrong": "عرفنا إزاي، وإيه اللي ممكن يكون غلط",
    "Network travel":
        "سفر على الشبكة",
    "Outside the server's program":
        "برّه برنامج السيرفر",
    "The server's own work":
        "شغل السيرفر نفسه",
    "less than {ms}":
        "أقل من {ms}",
    "about {ms}":
        "حوالي {ms}",
    "about {low} to {high}":
        "حوالي من {low} لـ {high}",
    "one or the other":
        "يا ده يا ده",
    "Was it the network or the server?":
        "المشكلة من الشبكة ولا من السيرفر؟",
    "This wait was too short to divide.":
        "الانتظار ده قصير جدًا، مفيش داعي نقسمه.",
    "The server timed this itself, so there is no network travel in it.":
        "السيرفر هو اللي قاس الوقت ده بنفسه، فمفيش فيه سفر على الشبكة.",
    "Network travel and the server's own work cannot be separated here: {reason}.":
        "هنا مينفعش نفصل سفر الشبكة عن شغل السيرفر: {reason}.",
    "The server timed itself: {server} of these {total} was its own work. The other {travel} passed outside it, "
    "on the network or in a queue.":
        "السيرفر قاس نفسه: من الـ {total} دول، {server} كانت شغله هو. والباقي {travel} عدّى برّه السيرفر، على الشبكة "
        "أو في طابور.",
    "This points to the server: of these {total}, {travel} was network travel and {server} was left for the "
    "server's own work (estimate).":
        "ده بيشاور على السيرفر: من الـ {total} دول، {travel} سفر على الشبكة، والباقي {server} لشغل السيرفر نفسه "
        "(تقدير).",
    "This points to the network or the distance: of these {total}, {travel} was network travel and {server} was "
    "left for the server's own work (estimate).":
        "ده بيشاور على الشبكة أو المسافة: من الـ {total} دول، {travel} سفر على الشبكة، والباقي {server} لشغل السيرفر "
        "نفسه (تقدير).",
    "This does not clearly point to one side: of these {total}, {travel} was network travel and {server} was left for"
    " the server's own work (estimate).":
        "ده مش بيشاور بوضوح على طرف واحد: من الـ {total} دول، {travel} سفر على الشبكة، والباقي {server} لشغل السيرفر"
        " نفسه (تقدير).",
    "How we know: the first round trip on this connection took {ms} ({source}). The request and its answer need "
    "about one more, and the rest is given to the server.":
        "عرفنا إزاي: أول مشوار رايح جاي على الاتصال ده أخد {ms} ({source}). الطلب والرد محتاجين مشوار زيه تقريبًا، "
        "والباقي بنحسبه على السيرفر.",
    "The server's receipt for this request arrived after {ms}, so the travel took no longer than that. Servers "
    "sometimes send the receipt a little late.":
        "إشعار السيرفر إنه استلم الطلب وصل بعد {ms}، يبقى السفر مأخدش أكتر من كده. وساعات السيرفر بيبعت الإشعار متأخر"
        " شوية.",
    "That trip was measured {n} seconds before this request, so it may be out of date.":
        "المشوار ده اتقاس قبل الطلب بـ {n} ثانية، فممكن يكون قديم.",
    "This was not recorded on the computer that asked. The trip between that computer and the recorder, about "
    "{ms}, is not in these numbers.":
        "التسجيل ده متعملش على الكمبيوتر اللي بعت الطلب. المشوار بين الكمبيوتر ده ومكان التسجيل، حوالي {ms}، مش محسوب"
        " في الأرقام دي.",
    "The trip was very short, so whatever answered is this computer or a machine near it. If that is a proxy, the"
    " way from it to the real server is inside the server's part.":
        "المشوار قصير جدًا، يبقى اللي رد هو الكمبيوتر ده أو جهاز قريب منه. لو ده proxy، فالطريق منه للسيرفر الحقيقي "
        "محسوب جوه جزء السيرفر.",
    "Why it is only an estimate: if the network became slower after that, or an answer was lost and sent again "
    "without a trace in the recording, the server's part looks bigger than it was. If a CDN or proxy answers for "
    "the site, the way behind it counts as the server.":
        "ليه ده تقدير بس: لو الشبكة بقت أبطأ بعد كده، أو رد ضاع واتبعت تاني من غير أثر في التسجيل، جزء السيرفر هيبان "
        "أكبر من الحقيقة. ولو اللي بيرد عن الموقع CDN أو proxy، فالطريق اللي وراه بيتحسب على السيرفر.",
    "the recording does not show this connection being opened, so the length of a trip to the server is not known":
        "التسجيل مش باين فيه فتح الاتصال ده، فمش معروف المشوار للسيرفر بياخد قد إيه",
    "Start the recording before you open the page or the program.":
        "ابدأ التسجيل قبل ما تفتح الصفحة أو البرنامج.",
    "a packet was lost while this connection was being opened, so its first round trip holds a waiting time and "
    "is not the length of a trip":
        "في packet ضاعت والاتصال ده بيتفتح، فأول مشوار فيه وقت انتظار ومينفعش نعتبره طول المشوار",
    "Record the same request again.":
        "سجّل نفس الطلب تاني.",
    "a packet was sent again during this wait, so part of the wait is neither travel nor the server's work":
        "في packet اتبعتت تاني أثناء الانتظار ده، فجزء من الانتظار لا هو سفر ولا شغل السيرفر",
    "Look at the lost packets first, then record the same request again.":
        "شوف الـ packets اللي ضاعت الأول، وبعدين سجّل نفس الطلب تاني.",
    "connecting took a second or longer, so it may hide a lost packet and cannot stand for the length of a trip":
        "فتح الاتصال أخد ثانية أو أكتر، فممكن يكون مستخبي فيه packet ضاعت ومينفعش نعتبره طول المشوار",
    "Record the same request with Wireshark: the packets show whether one was lost.":
        "سجّل نفس الطلب بـ Wireshark: الـ packets هتبيّن لو في واحدة ضاعت.",
    "this request went through a proxy, so the connection's round trip is the trip to the proxy and not to the "
    "server":
        "الطلب ده عدّى على proxy، فمشوار الاتصال هو المشوار للـ proxy مش للسيرفر",
    "Record at the proxy, or repeat the request without it.":
        "سجّل عند الـ proxy، أو كرّر الطلب من غيره.",
    "an earlier request opened this connection, and this file does not say how long a trip on it takes":
        "طلب قبله هو اللي فتح الاتصال ده، والملف مش بيقول المشوار عليه بياخد قد إيه",
    "Record with Wireshark and start before the connection opens.":
        "سجّل بـ Wireshark وابدأ قبل ما الاتصال يتفتح.",
    "this file times the trip to the server together with other work, so the trip alone is not known":
        "الملف ده بيقيس المشوار للسيرفر مع شغل تاني، فالمشوار لوحده مش معروف",
    "Record the same request with Wireshark.":
        "سجّل نفس الطلب بـ Wireshark.",
    "the evidence for this request does not say how long a trip to the server takes":
        "الأدلة بتاعة الطلب ده مش بتقول المشوار للسيرفر بياخد قد إيه",
    "Add a packet capture, a browser HAR or curl output of this request. If this recording was added with an "
    "older version, add the same file again.":
        "ضيف packet capture أو browser HAR أو ملف curl للطلب ده. لو التسجيل ده اتضاف بنسخة أقدم، ضيف نفس الملف تاني.",
    "the answer came back faster than this connection's first round trip, so that trip cannot stand for this "
    "request":
        "الرد رجع أسرع من أول مشوار على الاتصال ده، فالمشوار ده مينفعش نقيس بيه الطلب ده",
    "Record the same request again, a few times.":
        "سجّل نفس الطلب تاني كذا مرة.",
    "the server says it worked longer than the whole wait lasted, so the two recordings do not fit together":
        "السيرفر بيقول إنه اشتغل وقت أطول من الانتظار كله، فالتسجيلين مش راكبين على بعض",
    "Check that both files describe the same request.":
        "اتأكد إن الملفين عن نفس الطلب.",
    # saved data, printing
    "Saved data": "البيانات المحفوظة",
    "Everything you add is copied to this computer, so every number can be checked later. A recording can hold private pages and passwords: delete what you no longer need.":
        "كل ملف بتضيفه بتتعمل منه نسخة على الكمبيوتر ده، عشان تقدر تراجع أي رقم بعدين. التسجيل ممكن يكون فيه صفحات خاصة وكلمات سر، فامسح اللي مابقتش محتاجه.",
    "The database is {size}. The copies of your files are in {folder}": "حجم قاعدة البيانات {size}. ونسخ ملفاتك موجودة في {folder}",
    "Nothing is saved yet.": "مفيش حاجة محفوظة لسه.",
    "Add a file": "ضيف ملف",
    "First event (UTC)": "أول حدث (UTC)",
    "Events": "الأحداث",
    "Copies of files": "نسخ الملفات",
    "Copies that no incident uses": "نسخ مفيش مشكلة بتستخدمها",
    "{n} folder(s), {size}. They stay when a file could not be read, or when the same file was added twice.":
        "عدد الفولدرات {n}، وحجمها {size}. دي بتفضل لما ملف مايتقريش، أو لما نفس الملف يتضاف مرتين.",
    "Delete these copies": "امسح النسخ دي",
    "Delete": "امسح",
    "Delete {scope} for good?": "تمسح {scope} نهائي؟",
    "This deletes {n} events and {size} of copied files from this computer. It cannot be undone. The original files you added stay where they are.":
        "ده هيمسح {n} حدث و {size} من نسخ الملفات من الكمبيوتر ده. ومفيش رجوع فيها. الملفات الأصلية بتاعتك هتفضل مكانها.",
    "Yes, delete it": "أيوه، امسح",
    "No, keep it": "لأ، سيبها",
    "Some files could not be deleted": "فيه ملفات ماعرفناش نمسحها",
    "Another program may have them open. Close it, then delete these folders yourself:": "ممكن برنامج تاني يكون فاتحها. اقفله، وبعدين امسح الفولدرات دي بنفسك:",
    "Deleted.": "اتمسحت.",
    "Nothing to delete": "مفيش حاجة تتمسح",
    "This incident is not saved here any more.": "المشكلة دي مابقتش محفوظة هنا.",
    "Print or save as PDF": "اطبع أو احفظ PDF",
    "Done by the proxy": "الـ proxy بيعملها",
    "The proxy looks the name up, not this computer, so this recording cannot show that time.":
        "الـ proxy هو اللي بيدوّر على الاسم مش الكمبيوتر ده، فالتسجيل ده مايقدرش يوريك الوقت ده.",
    "the server": "السيرفر",
    "The saved data could not be read": "ماعرفناش نقرا البيانات المحفوظة",
    "The file {file} is damaged, locked by another program, or not a {name} database: {error}. Close other copies of {name} and try again, or start with another file.":
        "الملف {file} تالف، أو برنامج تاني قافل عليه، أو مش قاعدة بيانات بتاعة {name}: {error}. اقفل أي نسخة تانية من {name} وجرب تاني، أو ابدأ بملف تاني.",
    "error code of the answer": "رقم الخطأ في الرد",
    # ready examples (nir/examples.py)
    "Ready examples": "أمثلة جاهزة",
    "Which one sounds like your problem? Press it to see what the answer looks like.": "أنهي واحد شبه مشكلتك؟ دوس عليه وشوف الإجابة بتبقى شكلها إيه.",
    "The recordings are made up, so the right answer is known. You can delete them later in Saved data.":
        "التسجيلات دي متألّفة، فإجابتها الصح معروفة. وتقدر تمسحها بعدين من البيانات المحفوظة.",
    "No file yet? Press the example that sounds like your problem": "معندكش ملف لسه؟ دوس على المثال اللي شبه مشكلتك",
    "Or a whole incident with several requests:": "أو مشكلة كاملة فيها كذا طلب:",
    "Or open a ready example": "أو افتح مثال جاهز",
    "The page opens after 3 seconds": "الصفحة بتفتح بعد 3 ثواني",
    "The server thinks for a long time.": "السيرفر بياخد وقت طويل يفكر.",
    "The first page is slow, the next ones are fine": "أول صفحة بطيئة واللي بعدها تمام",
    "Finding the server's address takes long.": "إيجاد عنوان السيرفر بياخد وقت.",
    "Everything on one site is a bit slow": "كل حاجة على موقع معين بطيئة شوية",
    "The way to the server is long.": "الطريق للسيرفر طويل.",
    "The page starts at once and then crawls": "الصفحة بتبدأ على طول وبعدين بتزحف",
    "The answer is large, or the line is thin.": "الرد كبير، أو خط النت ضعيف.",
    "\"This site can't be reached\"": "\"This site can't be reached\" (الموقع مش بيفتح)",
    "The name does not exist: a typing mistake.": "الاسم مش موجود: غلطة في الكتابة.",
    "No site opens at all": "ولا موقع بيفتح",
    "The DNS server does not answer.": "الـ DNS server مابيردش.",
    "The program says \"connection refused\"": "البرنامج بيقول \"connection refused\"",
    "Nothing is listening on that port.": "مفيش حاجة شغالة على الـ port ده.",
    "It works at home and not at work": "شغال في البيت ومش شغال في الشغل",
    "A firewall on the way says no.": "فيه firewall في الطريق بيقول لأ.",
    "One site never opens, others do": "موقع واحد مابيفتحش والباقي بيفتح",
    "The connection is cut while it is being secured.": "الاتصال بيتقطع وهو بيتشفّر.",
    "After 30 seconds the page shows an error": "بعد 30 ثانية الصفحة بتطلع خطأ",
    "The server ends the connection without a word.": "السيرفر بيقفل الاتصال من غير ولا كلمة.",
    "The page keeps loading": "الصفحة بتفضل تحمّل",
    "The recording stopped before the answer came.": "التسجيل وقف قبل ما الرد ييجي.",
    "Slow only inside the company": "بطيء جوه الشركة بس",
    "The company proxy waits for the site.": "الـ proxy بتاع الشركة مستني الموقع.",
    "An error page comes quickly": "صفحة خطأ بتطلع بسرعة",
    "The server answers, but with an error.": "السيرفر بيرد، بس بخطأ.",
    "The program hangs, and it is not a web page": "البرنامج بيعلّق، وهو مش صفحة ويب",
    "A database question: only a clue is possible.": "سؤال لقاعدة بيانات: هنقدر نديك دليل بس.",
    # requests that did not work (nir/trouble.py)
    "The proxy answered with the error {code}, so the way to the server was not opened.":
        "الـ proxy رد بالخطأ {code}، فالطريق للسيرفر مااتفتحش.",
    "This was the proxy's answer, not the server's. Before a proxy answers, it finds {host} and connects to it, so the delay is at the proxy or on its way to {host}.":
        "ده رد الـ proxy مش السيرفر. الـ proxy قبل ما يرد بيدوّر على {host} ويتصل بيه، يبقى التأخير عند الـ proxy أو في طريقه لـ {host}.",
    "A clue, not a measurement: after the connection opened, or after something the client sent, the longest silence before the server sent anything was {ms} ({frames}). It is the server's delay only if the server owed an answer.":
        "ده دليل بس، مش قياس: بعد ما الاتصال فتح، أو بعد حاجة بعتها الـ client، أطول سكوت قبل ما السيرفر يبعت أي حاجة كان {ms} ({frames}). ده يبقى تأخير من السيرفر بس لو كان عليه رد.",
    "Check first: did the same page open a moment later over TCP? Then only the first try was lost.":
        "اتأكد الأول: نفس الصفحة فتحت بعدها بلحظة عن طريق TCP؟ يبقى أول محاولة بس هي اللي ضاعت.",
    "Check first: do other names work? Then try another DNS server.":
        "اتأكد الأول: الأسماء التانية شغالة؟ بعد كده جرّب DNS server تاني.",
    "Check first: does the same site open from another network, for example a phone's?":
        "اتأكد الأول: نفس الموقع بيفتح من شبكة تانية، زي نت الموبايل؟",
    "Check first: is one side very old? Update the program, or allow a newer TLS version on the server.":
        "اتأكد الأول: فيه طرف قديم جداً؟ حدّث البرنامج، أو اسمح بنسخة TLS أحدث على السيرفر.",
    "Check first: is the DNS server's address in the network settings right, and is that server on?":
        "اتأكد الأول: عنوان الـ DNS server في إعدادات الشبكة صح؟ والسيرفر ده شغال؟",
    "Check first: is the certificate expired or made for another name, and is this computer's date right?":
        "اتأكد الأول: الشهادة منتهية أو معمولة لاسم تاني؟ وتاريخ الكمبيوتر ده مظبوط؟",
    "Check first: is the name spelled right? A name used only inside a company is found only on its own network or VPN.":
        "اتأكد الأول: الاسم مكتوب صح؟ الاسم اللي بيُستخدم جوه شركة بس مش هتلاقيه غير من شبكتها أو من الـ VPN بتاعها.",
    "Check first: the DNS server's address in the network settings, then the connection to the router.":
        "اتأكد الأول من عنوان الـ DNS server في إعدادات الشبكة، وبعده الاتصال بالراوتر.",
    "Check first: the address, the VPN, and the rules of the firewall or router named above.":
        "اتأكد الأول من العنوان، والـ VPN، وقواعد الـ firewall أو الراوتر المكتوب فوق.",
    "Check first: the server's own log at this moment.":
        "بُص الأول على الـ log بتاع السيرفر في اللحظة دي.",
    "Check first: the server's own log at this moment: did the request arrive, and what was it doing?":
        "بُص الأول على الـ log بتاع السيرفر في اللحظة دي: الطلب وصل؟ وكان بيعمل إيه؟",
    "Could not be reached, {n} times":
        "ماعرفناش نوصله، {n} مرة",
    "In plain words: HTTP/3 uses UDP, and nothing came back. Many firewalls block it. A browser then tries again the older way, over TCP.":
        "يعني HTTP/3 بيستخدم UDP، ومفيش أي حاجة رجعت. فيه firewalls كتير بتمنعه. المتصفح ساعتها بيجرب تاني بالطريقة الأقدم، عن طريق TCP.",
    "In plain words: a device on the way answered in the server's place, so this is not a slow server. The server's own program was never asked.":
        "يعني جهاز في الطريق رد بدل السيرفر، فده مش سيرفر بطيء. البرنامج اللي على السيرفر ماوصلوش السؤال أصلاً.",
    "In plain words: one side did not accept the other side's certificate (its identity card), so no encrypted connection was made and no request was sent.":
        "يعني طرف ماقبلش شهادة الطرف التاني (البطاقة بتاعته)، فمفيش اتصال مشفر اتعمل ومفيش طلب اتبعت.",
    "In plain words: the DNS server answered that this name does not exist, so the computer never got an address to connect to.":
        "يعني الـ DNS server رد وقال إن الاسم ده مش موجود، فالكمبيوتر ماخدش عنوان يتصل بيه.",
    "In plain words: the DNS server answered, but with an error ({rcode}) instead of an address. The fault is at the DNS server or behind it, not at the website.":
        "يعني الـ DNS server رد، بس بخطأ ({rcode}) بدل العنوان. العيب عند الـ DNS server أو وراه، مش عند الموقع.",
    "In plain words: the computer asked for the address and got no reply at all. Without the address, nothing else can start.":
        "يعني الكمبيوتر سأل عن العنوان وماجالوش أي رد. ومن غير العنوان مفيش حاجة تانية تقدر تبدأ.",
    "In plain words: the connection opened, but it ended while the two sides were still agreeing on encryption, so no request was sent. A firewall that blocks this site can look exactly like this.":
        "يعني الاتصال فتح، بس انتهى والطرفين لسه بيتفقوا على التشفير، فمفيش طلب اتبعت. لو فيه firewall مانع الموقع ده، الشكل بيبقى كده بالظبط.",
    "In plain words: the encrypted connection was stopped before it was ready, so no request was sent.":
        "يعني الاتصال المشفر اتوقف قبل ما يجهز، فمفيش طلب اتبعت.",
    "In plain words: the program stopped waiting. Usually its own time limit ran out, or someone closed the page. The server had not answered yet.":
        "يعني البرنامج بطّل يستنى. غالباً المهلة بتاعته خلصت، أو حد قفل الصفحة. والسيرفر لسه ماكانش رد.",
    "In plain words: the question to the DNS server could not be delivered, so no name can be turned into an address.":
        "يعني السؤال ماعرفش يوصل للـ DNS server، فمفيش اسم هيتحول لعنوان.",
    "In plain words: the question was sent and the answer had not started yet. The real wait is longer than this number, but the recording cannot show how long.":
        "يعني السؤال اتبعت والرد لسه مابدأش. الانتظار الحقيقي أطول من الرقم ده، بس التسجيل مايقدرش يقول أطول بقد إيه.",
    "In plain words: the server took the request and then ended the connection without a word. Usually its program crashed or restarted, or a proxy or firewall in between gave up waiting.":
        "يعني السيرفر استلم الطلب وبعدين قفل الاتصال من غير ولا كلمة. غالباً البرنامج بتاعه وقع أو عمل restart، أو فيه proxy أو firewall في النص زهق من الانتظار.",
    "In plain words: the two sides found no encryption settings that both accept, so no request was sent.":
        "يعني الطرفين مالقوش إعدادات تشفير الاتنين يقبلوها، فمفيش طلب اتبعت.",
    "It happened {n} times, from {first} to {last} UTC.":
        "ده حصل {n} مرة، من {first} لحد {last} بتوقيت UTC.",
    "Names that DNS could not find: {n}. For example {host} ({rcode}). This is often harmless: programs try names that do not exist.":
        "أسماء الـ DNS مالقهاش: {n}. مثلاً {host} ({rcode}). ده غالباً مش مشكلة: البرامج بتجرب أسماء مش موجودة.",
    "Names that were looked up: {names}.":
        "الأسماء اللي اتسأل عنها: {names}.",
    "Next time, keep recording until the page opens or shows an error.":
        "المرة الجاية سيب التسجيل شغال لحد ما الصفحة تفتح أو تطلع خطأ.",
    "No address found ({rcode}), {n} times":
        "مالقاش عنوان ({rcode})، {n} مرة",
    "No answer yet":
        "لسه مفيش رد",
    "Nothing was sent on this connection while it was recorded, so there is no request to measure. Programs often open a spare connection. If the program should have used it, look at the program.":
        "مفيش حاجة اتبعتت على الاتصال ده وقت التسجيل، فمفيش طلب نقيسه. البرامج كتير بتفتح اتصال احتياطي. لو المفروض البرنامج كان يستخدمه، بُص على البرنامج نفسه.",
    "Requests that never got an answer: {n}. For example {host}: {failure}.":
        "طلبات ماجالهاش رد خالص: {n}. مثلاً {host}: {failure}.",
    "Requests: {n}, for example {request}.":
        "الطلبات: {n}، مثلاً {request}.",
    "Start recording first, then open the page or program, and record all traffic, not only DNS.":
        "ابدأ التسجيل الأول، وبعدين افتح الصفحة أو البرنامج، وسجّل كل الـ traffic مش الـ DNS بس.",
    "The DNS server could not be reached, so there is no address for {host}.":
        "ماعرفناش نوصل للـ DNS server، فمفيش عنوان لـ {host}.",
    "The DNS server found no address for {host}: {rcode}.":
        "الـ DNS server مالقاش عنوان لـ {host}: {rcode}.",
    "The DNS server never answered the question for {host}.":
        "الـ DNS server ماردش خالص على السؤال عن {host}.",
    "The DNS server never answered, {n} times":
        "الـ DNS server ماردش خالص، {n} مرة",
    "The client (the side that asked) ended it after {ms}.":
        "الـ client (الطرف اللي بيسأل) قفله بعد {ms}.",
    "The connection to {host} ended while it was being secured.":
        "الاتصال بـ {host} انتهى وهو لسه بيتشفّر.",
    "The encrypted connection to {host} was stopped before any request.":
        "الاتصال المشفر بـ {host} اتوقف قبل أي طلب.",
    "The recording holds DNS lookups but no connection after them, so there is no request to time.":
        "التسجيل فيه أسئلة DNS بس مفيش اتصال بعدها، فمفيش طلب نقيس وقته.",
    "The server answered with the error {code}: it did not accept this request.":
        "السيرفر رد بالخطأ {code}: ماقبلش الطلب ده.",
    "The server answered with the error {code}: it had a problem of its own.":
        "السيرفر رد بالخطأ {code}: كان عنده مشكلة هو نفسه.",
    "The server ended it after {ms}.":
        "السيرفر قفله بعد {ms}.",
    "The slowest step that did finish took {ms}.":
        "أبطأ خطوة خلصت فعلاً أخدت {ms}.",
    "This connection does not speak HTTP or HTTPS (it can be a database, SSH or mail), so only the connection itself was timed.":
        "الاتصال ده مش HTTP ولا HTTPS (ممكن يكون قاعدة بيانات أو SSH أو إيميل)، فاللي اتقاس هو فتح الاتصال بس.",
    "This connection does not use HTTP or HTTPS (for example a database, SSH or mail), so Stallmark cannot tell where one request ends and the next begins. The program's or the server's own log can give this number.":
        "الاتصال ده مش HTTP ولا HTTPS (زي قاعدة بيانات أو SSH أو إيميل)، فـ Stallmark مايقدرش يعرف طلب بيخلص فين واللي بعده بيبدأ فين. الـ log بتاع البرنامج أو السيرفر يقدر يديك الرقم ده.",
    "This connection opened, but nothing was sent on it.":
        "الاتصال ده فتح، بس مفيش حاجة اتبعتت عليه.",
    "What the recording shows: {failure}.":
        "اللي ظاهر في التسجيل: {failure}.",
    "longest silence":
        "أطول سكوت",
    "no reply: the computer asked {n} times over {ms} and the DNS server never answered":
        "مفيش رد: الكمبيوتر سأل {n} مرة خلال {ms} والـ DNS server ماردش خالص",
    "no reply: the computer tried HTTP/3 {n} times over {ms} and nothing answered":
        "مفيش رد: الكمبيوتر جرّب HTTP/3 {n} مرة خلال {ms} ومحدش رد",
    "no way there: {who} answered that it knows no way to that network":
        "مفيش طريق: {who} رد وقال إنه مايعرفش طريق للشبكة دي",
    "no way there: {who} answered that no service is listening on that port":
        "مفيش طريق: {who} رد وقال إن مفيش خدمة شغالة على الـ port ده",
    "no way there: {who} answered that this address cannot be reached":
        "مفيش طريق: {who} رد وقال إن العنوان ده مايتوصلوش",
    "not allowed: {who} answered that a rule blocks this connection":
        "ممنوع: {who} رد وقال إن فيه قاعدة بتمنع الاتصال ده",
    "still waiting when the recording ended, after at least {ms}":
        "كان لسه مستني لما التسجيل خلص، بعد {ms} على الأقل",
    "the client (the side that asked) ended the connection after {ms}, before any answer came":
        "الـ client (الطرف اللي بيسأل) قفل الاتصال بعد {ms}، قبل ما ييجي أي رد",
    "the client (the side that asked) stopped the handshake after {ms} with the message {alert}":
        "الـ client (الطرف اللي بيسأل) وقّف الـ handshake بعد {ms} بالرسالة {alert}",
    "the server ended the connection after {ms}, without an answer":
        "السيرفر قفل الاتصال بعد {ms} من غير رد",
    "the server stopped the handshake after {ms} with the message {alert}":
        "السيرفر وقّف الـ handshake بعد {ms} بالرسالة {alert}",
    "waited, without a result":
        "استنى من غير نتيجة",
    "{host} could not be reached.":
        "ماعرفناش نوصل لـ {host}.",
    "{host} cut the connection after {ms} without answering.":
        "{host} قطع الاتصال بعد {ms} من غير ما يرد.",
    "{host} had not answered after {ms}, and the client stopped waiting.":
        "{host} ماكانش رد بعد {ms}، والـ client بطّل يستنى.",
    "{host} had not answered yet when the recording ended: at least {ms}.":
        "{host} ماكانش لسه رد لما التسجيل خلص: {ms} على الأقل.",
    "{host} was silent for {ms} at one point, but this is not HTTP, so it may not be a delay.":
        "{host} سكت {ms} في وقت من الأوقات، بس ده مش HTTP، فممكن مايكونش تأخير.",
}
