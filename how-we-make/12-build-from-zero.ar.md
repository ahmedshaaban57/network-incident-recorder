<div dir="rtl">

# 12. ابنيه لوحدك من الصفر

هنبني نسخة صغيرة من Stallmark، من فولدر فاضي لحد صفحة شغالة. اسمها **mini**. حوالي 300 سطر مع التيستات، وكل حتة مشروحة.

**ليه نسخة صغيرة؟** Stallmark الحقيقي فوق ‎10,000 سطر، ومحدش بيكتب ده مرة واحدة. بس الفكرة كلها في الـ 300 سطر دول. الباقي حالات خاصة وواجهة، وهتلاقيه ملف ملف في [الصفحة 13](13-every-file.ar.md).

الكود اللي هنا متجرّب: فيه تيست في المشروع بياخد الكود من الصفحة دي نفسها ويشغّله.

## قبل ما تبدأ

محتاج 3 حاجات:

| الحاجة | منين | ليه |
|---|---|---|
| Python 3.10 أو أحدث | `python.org` | اللغة اللي هنكتب بيها |
| Wireshark | `wireshark.org` | جواه TShark، اللي بيقرا التسجيلات (الخطوة 6 بس) |
| Notepad أو VS Code | موجود عندك | تكتب فيه الكود |

1. افتح File Explorer، وادخل على Documents.
2. كليك يمين، New، Folder، وسمّيه `mini`.
3. ادخل جواه. دوس على شريط العنوان فوق، اكتب `cmd`، ودوس Enter.
4. هتفتح شاشة سودا مكتوب فيها مكان الفولدر. هنا هنكتب الأوامر.

اتأكد إن Python موجود:

</div>

```text
python --version
```

<div dir="rtl">

لازم تشوف حاجة زي `Python 3.13.1`. (على Linux و Mac اكتب `python3` بدل `python` في كل الأوامر.)

**إزاي تعمل ملف:** اكتب `notepad event.py` ودوس Enter، وقول Yes. الزق الكود، ودوس Ctrl+S.

## الفكرة في 3 سطور

1. أي طلب إنترنت بيعدّي على خطوات: DNS، بعدها TCP، بعدها TLS، بعدها انتظار السيرفر، بعدها التحميل.
2. كل خطوة ليها **بداية** و**نهاية**. كل واحدة فيهم اسمها **حدث** (event).
3. النهاية ناقص البداية = وقت الخطوة. أول خطوة عدّت حدّها هي مكان البطء.

## الخطوة 1: شكل الحدث، والرفض بدل التخمين

**عايزين إيه؟** شكل واحد لأي حدث جاي من أي أداة. ولو السطر غلط نرفضه ونقول ليه.

</div>

```python
# file: event.py
from datetime import datetime

PHASES = ("dns", "tcp", "tls", "app", "transfer")


def check(rec):
    """Return the event with its time in microseconds, or raise ValueError with the reason."""
    for key in ("ts", "request_id", "phase", "edge"):
        if not isinstance(rec.get(key), str) or not rec[key]:
            raise ValueError(f"missing {key}")
    if rec["phase"] not in PHASES:
        raise ValueError(f"unknown phase {rec['phase']}")
    if rec["edge"] not in ("start", "end"):
        raise ValueError(f"unknown edge {rec['edge']}")
    when = datetime.fromisoformat(rec["ts"].replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("the time has no timezone")
    return {**rec, "us": round(when.timestamp() * 1_000_000)}
```

<div dir="rtl">

**سطر سطر:**

- `PHASES`: الخطوات الخمسة بالترتيب. الترتيب مهم، لأننا هندوّر على **أول** خطوة بطيئة.
- `for key in ...`: كل حدث لازم فيه وقت، ورقم طلب، وخطوة، وبداية ولا نهاية. ناقص واحد؟ `raise ValueError` يعني "وقف وقول السبب".
- `replace("Z", "+00:00")`: حرف Z معناه UTC، و Python 3.10 مابيفهموش.
- `when.tzinfo is None`: وقت من غير timezone ممكن يكون القاهرة أو لندن. **مابنخمنش، بنرفض.**
- `us`: الوقت بالميكروثانية كرقم صحيح. الأرقام الصحيحة بتتطرح من غير كسور غلط.

**في Stallmark الحقيقي:** `nir/schema.py`.

## الخطوة 2: نحفظ في قاعدة بيانات

**عايزين إيه؟** نقرا ملف فيه حدث في كل سطر (الشكل ده اسمه JSON Lines)، ونحفظه. ونحفظ معاه السطر الأصلي ورقمه، عشان أي رقم نقوله بعدين يبقى ليه دليل.

</div>

```python
# file: store.py
import json
import sqlite3

from event import check

TABLES = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, request_id TEXT, phase TEXT, edge TEXT, us INTEGER,
    source TEXT, raw TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS rejects (source TEXT, raw TEXT, reason TEXT);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.executescript(TABLES)
    return db


def add_file(db, path):
    """Read one JSON Lines file. Returns (how many lines were good, how many were rejected)."""
    good = bad = 0
    with open(path, encoding="utf-8") as lines, db:
        for number, raw in enumerate(lines, start=1):
            raw = raw.strip()
            if not raw:
                continue
            source = f"{path}:{number}"
            try:
                e = check(json.loads(raw))
            except ValueError as why:
                db.execute("INSERT INTO rejects VALUES (?,?,?)", (source, raw, str(why)))
                bad += 1
                continue
            db.execute("INSERT OR IGNORE INTO events (request_id, phase, edge, us, source, raw) VALUES (?,?,?,?,?,?)",
                       (e["request_id"], e["phase"], e["edge"], e["us"], source, raw))
            good += 1
    return good, bad
```

<div dir="rtl">

**سطر سطر:**

- `sqlite3`: قاعدة بيانات جاهزة جوه Python. كلها ملف واحد، ومن غير سيرفر.
- `raw TEXT UNIQUE` و `INSERT OR IGNORE`: نفس السطر لو اتضاف مرتين بيتحفظ مرة واحدة. من غير كده الحساب هيبوظ.
- `with ... db`: كل الملف بيتحفظ مرة واحدة. لو حصل عطل في النص، مفيش حاجة بتتحفظ ناقصة.
- علامات `?`: القيم بتتبعت لوحدها. **عمرك ما تلزق كلام المستخدم جوه أمر SQL**، دي ثغرة مشهورة اسمها SQL injection.
- `rejects`: السطر الغلط مابيضيعش. بيتحفظ ومعاه السبب.
- `json.loads` لو السطر مش JSON بترمي خطأ من نوع `ValueError`، فنفس الـ `except` بيمسكه.

**في Stallmark الحقيقي:** `nir/store.py` و `nir/importer.py`.

## الخطوة 3: الحساب، قلب البرنامج

</div>

```python
# file: timeline.py
from event import PHASES

LIMITS_MS = {"dns": 100, "tcp": 100, "tls": 200, "app": 1000, "transfer": 1000}


def measure(db):
    """{request: {phase: milliseconds, or None when an edge is missing}}"""
    edges = {}
    for rid, phase, edge, us in db.execute("SELECT request_id, phase, edge, us FROM events ORDER BY us"):
        edges.setdefault(rid, {}).setdefault(phase, {}).setdefault(edge, []).append(us)
    out = {}
    for rid, phases in edges.items():
        out[rid] = {}
        for phase in PHASES:
            start, end = (phases.get(phase, {}).get(edge, []) for edge in ("start", "end"))
            sure = len(start) == 1 and len(end) == 1 and end[0] >= start[0]
            out[rid][phase] = (end[0] - start[0]) / 1000 if sure else None
    return out


def answer(steps):
    """One sentence: where did the slowness start?"""
    unknown = []
    for phase in PHASES:
        ms = steps[phase]
        if ms is None:
            unknown.append(phase)
        elif ms > LIMITS_MS[phase]:
            text = f"The delay starts in {phase}: {ms:.0f} ms."
            return text + (f" Not recorded before it: {', '.join(unknown)}." if unknown else "")
    return "No recorded step was slow." + (f" Not recorded: {', '.join(unknown)}." if unknown else "")
```

<div dir="rtl">

**سطر سطر:**

- أول حلقة `for` بترتب الأحداث كده: الطلب، وجواه الخطوة، وجواها البداية والنهاية.
- `sure`: لازم بداية **واحدة** ونهاية **واحدة**، والنهاية بعد البداية. غير كده `None`، يعني **مش معروف**. دي أهم قاعدة في المشروع كله: رقم غلط أسوأ من "مش عارف".
- `/ 1000`: من ميكروثانية لملي ثانية.
- `answer`: بتمشي على الخطوات بالترتيب، وتقف عند أول واحدة بطيئة. ولو فيه خطوة قبلها مش معروفة، بتقول ده بصراحة، لأن البطء ممكن يكون بدأ هناك.

**في Stallmark الحقيقي:** `nir/timeline.py`.

## الخطوة 4: أوامر نكتبها

</div>

```python
# file: mini.py
import sys

import store
import timeline


def show(db):
    for rid, steps in timeline.measure(db).items():
        print(rid)
        for phase, ms in steps.items():
            print(f"  {phase:9}", "unknown" if ms is None else f"{ms:.1f} ms")
        print("  =>", timeline.answer(steps))


def main(args):
    db = store.connect("mini.db")
    if args[:1] == ["add"] and len(args) == 2:
        good, bad = store.add_file(db, args[1])
        print(f"{good} events, {bad} rejected")
    elif args == ["show"]:
        show(db)
    elif args == ["page"]:
        import page
        page.serve(db)
    else:
        print("Use: python mini.py add FILE  |  python mini.py show  |  python mini.py page")


if __name__ == "__main__":
    main(sys.argv[1:])
```

<div dir="rtl">

`sys.argv` هي الكلام اللي كتبته بعد اسم البرنامج. فـ `python mini.py add first.jsonl` بيوصل على شكل `["add", "first.jsonl"]`.

**نجرّب.** اعمل ملف `first.jsonl` فيه الأربع سطور دول. آخر سطر غلط بقصد (مفيش timezone):

</div>

```json
{"ts": "2026-12-10T09:00:00.000Z", "request_id": "r1", "phase": "dns", "edge": "start"}
{"ts": "2026-12-10T09:00:00.800Z", "request_id": "r1", "phase": "dns", "edge": "end"}
{"ts": "2026-12-10T09:00:00.801Z", "request_id": "r1", "phase": "tcp", "edge": "start"}
{"ts": "2026-12-10T09:00:00.850", "request_id": "r1", "phase": "tcp", "edge": "end"}
```

```text
python mini.py add first.jsonl
python mini.py show
```

<div dir="rtl">

لازم تشوف:

</div>

```text
3 events, 1 rejected
r1
  dns       800.0 ms
  tcp       unknown
  tls       unknown
  app       unknown
  transfer  unknown
  => The delay starts in dns: 800 ms.
```

<div dir="rtl">

مبروك، البرنامج بيشتغل. خد بالك: الـ tcp طلعت `unknown` ومش صفر، لأن نهايتها اترفضت.

**في Stallmark الحقيقي:** `nir/cli.py`.

## الخطوة 5: قياس حقيقي بـ curl، وإجابة عارفينها مقدماً

لحد دلوقتي كتبنا الأرقام بإيدينا. دلوقتي هنقيس بجد. بس إزاي نعرف إن القياس صح؟ **نعمل سيرفر بنأخّره إحنا بإيدينا**، ونشوف البرنامج هيقول كام. دي أهم فكرة في كل التيستات.

</div>

```python
# file: slow_server.py
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

WAIT_S = 1.5


class Slow(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(WAIT_S)
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Slow).serve_forever()
```

<div dir="rtl">

`127.0.0.1` معناها "الجهاز ده بس". محدش من بره يقدر يوصله.

`curl` أداة موجودة في Windows أصلاً. بتطلب صفحة وبتقول كل خطوة خلصت بعد كام ثانية. هنكتب **مترجم** (اسمه adapter) من كلام curl للشكل بتاعنا:

</div>

```python
# file: from_curl.py
import json
import subprocess
import sys
import time
from datetime import datetime, timezone

# phase: (when it starts, when it ends), as curl calls these moments
MOMENTS = {"dns": (None, "time_namelookup"), "tcp": ("time_namelookup", "time_connect"),
           "tls": ("time_connect", "time_appconnect"), "app": ("time_pretransfer", "time_starttransfer"),
           "transfer": ("time_starttransfer", "time_total")}


def events(times, started, request_id):
    for phase, (first, last) in MOMENTS.items():
        if not times[last]:
            continue   # curl writes 0 for a step that did not happen, such as TLS on plain http
        for edge, name in (("start", first), ("end", last)):
            at = started + (times[name] if name else 0)
            ts = datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="microseconds")
            yield {"ts": ts, "request_id": request_id, "phase": phase, "edge": edge}


if __name__ == "__main__":
    url, out = sys.argv[1:]
    started = time.time()
    run = subprocess.run(["curl", "-s", "-o", "body.tmp", "-w", "%{json}", url], capture_output=True, text=True)
    with open(out, "w", encoding="utf-8") as fh:
        for e in events(json.loads(run.stdout), started, f"curl-{started:.0f}"):
            fh.write(json.dumps(e) + "\n")
    print("written to", out)
```

<div dir="rtl">

**سطر سطر:**

- `MOMENTS`: curl بيعدّ من لحظة البداية. فخطوة TCP مثلاً بتبدأ لما الـ DNS يخلص، وتنتهي عند `time_connect`.
- `if not times[last]`: خطوة ماحصلتش؟ مانكتبهاش. لو كتبناها هتطلع "0 ملي ثانية" ودي كدبة.
- `subprocess.run`: بيشغّل برنامج تاني وياخد كلامه.
- `-w "%{json}"`: بيقول لـ curl اكتب الأوقات كلها في الآخر.

**نجرّب.** افتح شاشة سودا **تانية** في نفس الفولدر (نفس طريقة أول مرة) وشغّل السيرفر، وسيبها مفتوحة:

</div>

```text
python slow_server.py
```

<div dir="rtl">

وارجع للشاشة الأولى:

</div>

```text
python from_curl.py http://127.0.0.1:8080/ real.jsonl
python mini.py add real.jsonl
python mini.py show
```

<div dir="rtl">

آخر سطر لازم يبقى قريب من: `The delay starts in app: 1503 ms. Not recorded before it: tls.`

إحنا أخّرنا 1500، والبرنامج قال حوالي 1503. **القياس صح.** وارجع اقفل السيرفر بـ Ctrl+C.

**في Stallmark الحقيقي:** `nir/adapters/curl.py`، و `lab/http_server.py`.

## الخطوة 6: نقرا تسجيل Wireshark

ده أهم مترجم. TShark بيقرا التسجيل ويدّينا الخانات اللي نطلبها. وإحنا بندوّر على 5 لحظات في كل اتصال:

| اللحظة | نعرفها إزاي |
|---|---|
| سؤال DNS ورده | packet فيها `dns.time`، يعني رد، ومكتوب عليها أخد كام |
| TCP بدأ | أول `SYN` |
| TCP خلص | `SYN` ومعاها `ACK` |
| الطلب اتبعت | `http.request` |
| الرد بدأ وخلص | أول packet فيها بيانات من السيرفر، والـ packet اللي عليها `http.response` |

</div>

```python
# file: from_pcap.py
import json
import subprocess
import sys
from datetime import datetime, timezone

FIELDS = ["frame.time_epoch", "tcp.stream", "tcp.flags.syn", "tcp.flags.ack", "tcp.len", "tcp.srcport",
          "http.request.method", "http.host", "http.response.code", "dns.qry.name", "dns.time"]


def packets(path):
    cmd = ["tshark", "-n", "-r", path, "-Y", "dns || tcp", "-T", "fields"]
    for name in FIELDS:
        cmd += ["-e", name]
    text = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in text.splitlines():
        yield dict(zip(FIELDS, line.split("\t")))


def events(path):
    lookups, streams, count = {}, {}, 0

    def event(at, rid, phase, edge):
        ts = datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="microseconds")
        return {"ts": ts, "request_id": rid, "phase": phase, "edge": edge}

    for p in packets(path):
        at = float(p["frame.time_epoch"])
        if p["dns.time"]:
            lookups[p["dns.qry.name"]] = (at - float(p["dns.time"]), at)
            continue
        if not p["tcp.stream"]:
            continue
        s = streams.setdefault(p["tcp.stream"], {"rid": None, "first": None, "opened": []})
        if p["tcp.flags.syn"] in ("1", "True"):
            s["opened"].append(at)
            s["server"] = p["tcp.srcport"]          # the last one to send a SYN is the server
        elif p["http.request.method"]:
            count += 1
            s["rid"], s["first"] = f"req-{count}", None
            name = p["http.host"].split(":")[0]
            if name in lookups:
                start, end = lookups.pop(name)
                yield event(start, s["rid"], "dns", "start")
                yield event(end, s["rid"], "dns", "end")
            if len(s["opened"]) == 2:               # SYN and SYN-ACK; anything else is not certain
                yield event(s["opened"][0], s["rid"], "tcp", "start")
                yield event(s["opened"][1], s["rid"], "tcp", "end")
                s["opened"] = []                    # a second request on this connection opens nothing
            yield event(at, s["rid"], "app", "start")
        elif s["rid"] and p["tcp.srcport"] == s["server"] and p["tcp.len"] != "0":
            if s["first"] is None:
                s["first"] = at
                yield event(at, s["rid"], "app", "end")
                yield event(at, s["rid"], "transfer", "start")
            if p["http.response.code"]:
                yield event(at, s["rid"], "transfer", "end")
                s["rid"] = None


if __name__ == "__main__":
    source, out = sys.argv[1:]
    with open(out, "w", encoding="utf-8") as fh:
        for e in events(source):
            fh.write(json.dumps(e) + "\n")
    print("written to", out)
```

<div dir="rtl">

**سطر سطر:**

- `-T fields -e NAME`: كل packet بتبقى سطر، والخانات بينها Tab. و `dict(zip(...))` بيدّي كل خانة اسمها.
- `lookups`: آخر سؤال DNS لكل اسم. البداية = وقت الرد ناقص `dns.time`.
- `streams`: `tcp.stream` هو رقم الاتصال عند TShark. لكل اتصال بنفتكر إيه اللي حصل عليه.
- `s["server"]`: أول SYN من جهازك، وتاني SYN (اللي معاها ACK) من السيرفر. فآخر واحد كتب هنا هو السيرفر.
- `lookups.pop`: السؤال بيتحسب على **أول** طلب بعده بس. الطلب التاني مادفعش وقت DNS.
- `len(s["opened"]) == 2`: لو SYN اتبعتت مرتين هيبقوا 3، ومش هنعرف نقيس أنهي. يبقى مانكتبش حاجة، وتطلع `unknown`.
- `http.response.code`: TShark بيكتبها على الـ packet اللي الرد **كمل** عندها.

**نجرّب** على التسجيل الجاهز في المشروع. انسخ `fixtures/lab-capture/capture.pcap` لفولدر `mini`، وابدأ بقاعدة بيانات جديدة (امسح `mini.db`):

</div>

```text
python from_pcap.py capture.pcap lab.jsonl
python mini.py add lab.jsonl
python mini.py show
```

<div dir="rtl">

**لو قال إن `tshark` مش موجود على Windows:** اكتب السطر ده الأول في نفس الشاشة:

</div>

```text
set PATH=%PATH%;C:\Program Files\Wireshark
```

<div dir="rtl">

في التسجيل ده 5 طلبات، والسيرفر أخّر تلاتة منهم بقصد. لازم تلاقي DNS حوالي 800 في الأول، و app حوالي 1501 في التاني، و DNS حوالي 1002 في التالت. دي نفس أرقام Stallmark الحقيقي بالظبط.

**في Stallmark الحقيقي:** `nir/adapters/pcap.py`. هو أكبر ملف، لأن الواقع أصعب: packets ضايعة، ومتكررة، وملخبطة، و HTTPS، و HTTP/2 و HTTP/3.

## الخطوة 7: صفحة ويب

</div>

```python
# file: page.py
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer

import timeline

STYLE = "body{font:16px sans-serif;max-width:700px;margin:2em auto}.bar{background:#2f7d5b;height:14px}.slow{background:#c0392b}"


def html(results):
    parts = [f"<!doctype html><meta charset=utf-8><title>mini</title><style>{STYLE}</style><h1>mini</h1>"]
    for rid, steps in results.items():
        parts.append(f"<h2>{escape(rid)}</h2><p>{escape(timeline.answer(steps))}</p>")
        longest = max((ms for ms in steps.values() if ms), default=1)
        for phase, ms in steps.items():
            if ms is None:
                parts.append(f"<div>{phase}: unknown</div>")
                continue
            slow = " slow" if ms > timeline.LIMITS_MS[phase] else ""
            parts.append(f"<div>{phase}: {ms:.1f} ms</div><div class='bar{slow}' style='width:{ms / longest * 100:.1f}%'></div>")
    return "".join(parts)


def handler(db):
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            body = html(timeline.measure(db)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return Page


def serve(db, port=8770):
    print(f"Open http://127.0.0.1:{port}/   (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", port), handler(db)).serve_forever()
```

<div dir="rtl">

**سطر سطر:**

- `escape`: لو اسم الطلب فيه كود HTML، بيتعرض ككلام ومابيتنفذش. من غيرها ملف خبيث ممكن يشغّل كود في صفحتك.
- `longest`: أطول خطوة بتاخد العرض كله، والباقي بالنسبة ليها.
- `slow`: اللي عدّت حدها لونها أحمر.

</div>

```text
python mini.py page
```

<div dir="rtl">

افتح المتصفح على `http://127.0.0.1:8770/`. هتشوف كل طلب، وجملة، وشريط لكل خطوة. للقفل: Ctrl+C.

**في Stallmark الحقيقي:** `nir/web.py` و `nir/ui.py` و `nir/static/`‎.

## الخطوة 8: تيستات

التيست كود بيجرّب الكود. لو غيّرت حاجة وبوّظت حاجة تانية، هيقولك فوراً.

</div>

```python
# file: test_mini.py
import unittest

import store
import timeline
from event import check


def steps_of(*events):
    db = store.connect(":memory:")
    for i, (phase, edge, us) in enumerate(events):
        db.execute("INSERT INTO events (request_id, phase, edge, us, source, raw) VALUES ('r', ?, ?, ?, '', ?)",
                   (phase, edge, us, str(i)))
    return timeline.measure(db)["r"]


class Mini(unittest.TestCase):
    def test_end_minus_start(self):
        self.assertEqual(steps_of(("dns", "start", 1000), ("dns", "end", 801000))["dns"], 800)

    def test_a_missing_end_is_unknown_not_zero(self):
        self.assertIsNone(steps_of(("dns", "start", 1000))["dns"])

    def test_two_starts_are_unknown(self):
        self.assertIsNone(steps_of(("tcp", "start", 1), ("tcp", "start", 2), ("tcp", "end", 3))["tcp"])

    def test_the_first_slow_step_is_the_answer(self):
        steps = {"dns": 10, "tcp": 500, "tls": 5, "app": 3000, "transfer": 1}
        self.assertIn("starts in tcp: 500 ms", timeline.answer(steps))

    def test_a_time_without_timezone_is_refused(self):
        with self.assertRaisesRegex(ValueError, "timezone"):
            check({"ts": "2026-12-10T09:00:00", "request_id": "r", "phase": "dns", "edge": "start"})


if __name__ == "__main__":
    unittest.main()
```

```text
python -m unittest test_mini.py
```

<div dir="rtl">

لازم آخر سطر يبقى `OK`. وعشان تتأكد إن التيست بجد: افتح `timeline.py`، غيّر `end[0] - start[0]` لـ `end[0] + start[0]`، وشغّله تاني. لازم يقول `FAILED`. رجّعها زي ما كانت. دي فكرة **mutation testing** اللي عملناها على المشروع كله.

**في Stallmark الحقيقي:** `tests/`‎ و `tests/hard/`‎.

## الخطوة 9: احفظ شغلك بـ Git، وارفعه

</div>

```text
git init
git add event.py store.py timeline.py mini.py slow_server.py from_curl.py from_pcap.py page.py test_mini.py
git commit -m "A small Stallmark"
```

<div dir="rtl">

كل `commit` نقطة تقدر ترجع لها. الرفع على GitHub خطوة خطوة في [الصفحة 8](08-github.ar.md).

**ماترفعش أبداً:** تسجيلات حقيقية من شبكتك، ولا ملفات مفاتيح، ولا `mini.db`. عشان كده كتبنا أسامي الملفات بالاسم.

## من mini لـ Stallmark: كبر إزاي؟

بنفس الترتيب اللي حصل فعلاً. كل سطر مشكلة قابلتنا، والحل، والملف.

| # | المشكلة | الحل | الملف |
|---|---|---|---|
| 1 | كذا أداة بتقيس نفس الطلب ومختلفين | نقيس كل مصدر لوحده، ومانخلطش ساعتين، ونعلّم على الخلاف | `timeline.py` |
| 2 | packets ضايعة من التسجيل | نقول "مش واضح" بدل رقم غلط | `adapters/pcap.py` |
| 3 | HTTPS متشفر | نستخدم ملف المفاتيح بتاع المتصفح | `adapters/pcap.py` |
| 4 | كذا طلب على نفس الاتصال (HTTP/2 و HTTP/3) | نمشي ورا كل stream لوحده | `adapters/pcap_streams.py` |
| 5 | المستخدم مش عارف نوع الملف | نبص جوه الملف ونعرفه | `ingest.py` |
| 6 | "مش معروف" مش بتفيد لوحدها | نقول تسجلها إزاي المرة الجاية | `hints.py` |
| 7 | الأرقام صعبة على المبتدئ | جملة واحدة ورسمة | `gui.py` و `ui.py` |
| 8 | تسجيل كبير بيملا الرام وبطيء | نقسمه بالاتصال، ونقرا الأجزاء جنب بعض | `adapters/pcap_split.py` |
| 9 | الطلب فشل أصلاً | نقول فشل فين، وأنهي packet بتثبت | `adapters/pcap_broken.py` و `trouble.py` |
| 10 | السيرفر بطيء ولا الشبكة؟ | نقدّر وقت السفر ونطرحه | `waiting.py` |
| 11 | المستخدم عايز عربي | قاموس بيترجم كل جملة | `i18n.py` و `arabic.py` |
| 12 | بيانات حساسة بتتحفظ | صفحة تشوفها وتمسحها | `saved.py` و `savedui.py` |

عايز تكمّل لوحدك؟ خد سطر واحد من الجدول، اكتب التيست بتاعه الأول، وبعدين الكود، وقارن بالملف الحقيقي.

---

[السابق](11-glossary.ar.md) · [الفهرس](README.md) · [التالي](13-every-file.ar.md)

</div>
