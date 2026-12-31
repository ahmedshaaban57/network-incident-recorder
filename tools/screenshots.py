"""Take the pictures of the guides again (docs/images/) from the program as it is now.

    NODE_PATH=$(npm root -g) python3 tools/screenshots.py      # needs node and Playwright with Chromium

All data in the pictures is made up: fixtures/incident-2026-12-10, the ready examples, two invented days for the
Compare page, and invented numbers for the live check (nothing is measured or sent).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from nir import ingest, livecheck, store, web  # noqa: E402

DAYS = {"2026-12-08": (24, 31, 48, 198, 60), "2026-12-09": (26, 33, 51, 1875, 64)}


def days(folder: str) -> str:
    path, lines = os.path.join(folder, "days.jsonl"), []
    for day, steps in DAYS.items():
        for i in range(6):
            ms, common = 0, {"branch": "cairo", "service": "web", "request_id": f"{day}-{i}", "host": "shop.example.com"}
            for phase, length in zip(("dns", "tcp", "tls", "app", "transfer"), steps):
                for edge, at in (("start", ms), ("end", ms + length + i)):
                    lines.append({**common, "ts": f"{day}T09:{i:02d}:{at // 1000:02d}.{at % 1000:03d}Z", "phase": phase, "edge": edge})
                ms += length + i
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(x) + "\n" for x in lines))
    return path


def made_up_check(*_, **__) -> livecheck.Check:
    def answers(ms, lost):
        return [None] * lost + [ms + i * ms / 100 for i in range(30 - lost)]
    router = livecheck.Target("192.168.1.1", "", True, times=answers(4.6, 0))
    outside = [livecheck.Target(a, n, times=answers(ms, lost)) for a, n, ms, lost in
               (("1.1.1.1", "Cloudflare", 189, 2), ("8.8.8.8", "Google", 190, 6), ("9.9.9.9", "Quad9", 180, 2))]
    route = livecheck.Route("192.168.1.1", "wifi")
    return livecheck.Check(livecheck.decide(route, router, outside), route, router, outside, 1796900000.0)


def smaller(folder: str) -> None:
    """256 colours are enough for these pages, and a third of the size (needs `pip install pillow`)."""
    try:
        from PIL import Image
    except ImportError:
        print("Pillow is not installed: the pictures stay three times bigger than they have to be")
        return
    for name in os.listdir(folder):
        if name.endswith(".png"):
            path = os.path.join(folder, name)
            with Image.open(path) as im:
                if im.mode != "P":
                    small = im.convert("RGB").quantize(256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
                    small.save(path, optimize=True)


def main() -> int:
    livecheck.run = made_up_check
    with tempfile.TemporaryDirectory() as tmp:
        full, empty = os.path.join(tmp, "incidents.db"), os.path.join(tmp, "empty.db")
        conn = store.connect(full)
        ingest.add_files(conn, full, [("two-days.jsonl", days(tmp))], "cairo", "web")
        conn.close()
        store.connect(empty).close()
        servers = [web.bind(db, port=0) for db in (full, empty)]
        for s in servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            code = subprocess.run(["node", os.path.join(ROOT, "tools", "screenshots.js"), os.path.join(ROOT, "docs", "images"),
                                   *(f"http://127.0.0.1:{s.server_address[1]}" for s in servers)]).returncode
            smaller(os.path.join(ROOT, "docs", "images"))
            return code
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()


if __name__ == "__main__":
    sys.exit(main())
