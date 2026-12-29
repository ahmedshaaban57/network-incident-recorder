"""Saved data: sizes, deleting one incident for good, and never touching anything else."""
import contextlib
import io
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from nir import cli, importer, ingest, saved, store, web


def event(branch="b", rid="r1", **more):
    return {"ts": "2026-12-28T10:00:00Z", "branch": branch, "service": "s", "request_id": rid, "phase": "dns", "edge": "start", **more}


class Saved(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "x.db")
        self.conn = store.connect(self.db)
        self.addCleanup(self.conn.close)

    def add(self, name, *events, branch="b"):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as fh:
            fh.write("".join(json.dumps(e) + "\n" for e in events))
        return path, ingest.add_files(self.conn, self.db, [(name, path)], branch, "s")[0]

    def folders(self):
        return sorted(os.listdir(saved.root(self.db))) if os.path.isdir(saved.root(self.db)) else []

    def test_deleting_one_incident_removes_its_rows_and_copies_and_nothing_else(self):
        original, _ = self.add("one.jsonl", event(detail="SECRET-ONE"), {"kind": "claim", "ts": "2026-12-28T10:00:00Z", "branch": "b",
                                                                        "service": "s", "author": "x", "text": "t"})
        self.add("two.jsonl", event("c"))
        self.assertEqual([(i.branch, i.events, len(i.folders)) for i in saved.incidents(self.conn, self.db)], [("b", 1, 1), ("c", 1, 1)])
        self.assertEqual(saved.delete(self.conn, self.db, "b", "s"), (1, 1, []))
        self.assertEqual([i.branch for i in saved.incidents(self.conn, self.db)], ["c"])
        self.assertEqual(len(self.folders()), 1)
        self.assertTrue(os.path.exists(original))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0], 0)
        with open(self.db, "rb") as fh:
            self.assertNotIn(b"SECRET-ONE", fh.read())   # really gone, not only hidden

    def test_a_deleted_file_can_be_added_again(self):
        _, first = self.add("one.jsonl", event())
        saved.delete(self.conn, self.db, "b", "s")
        _, again = self.add("one.jsonl", event())
        self.assertEqual((first.events, again.events), (1, 1))

    def test_a_file_shared_by_two_incidents_stays_until_the_second_is_deleted(self):
        self.add("both.jsonl", event("b"), event("c"))
        self.assertEqual(saved.delete(self.conn, self.db, "b", "s")[1], 0)
        self.assertEqual(len(self.folders()), 1)
        self.assertEqual(saved.delete(self.conn, self.db, "c", "s")[1], 1)
        self.assertEqual(self.folders(), [])

    def test_duplicates_and_rejects_go_with_their_file(self):
        self.add("one.jsonl", event(), {"phase": "nonsense"})
        self.add("again.jsonl", event(), event(rid="r2"))   # one duplicate of the first file
        self.assertEqual(saved.delete(self.conn, self.db, "b", "s")[0], 2)
        for table in ("events", "duplicates", "rejects", "sources"):
            self.assertEqual(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
        self.assertEqual(self.folders(), [])

    def test_a_path_that_only_looks_like_a_copy_is_never_followed(self):
        outside = os.path.join(self.tmp.name, "keep")
        os.makedirs(outside)
        os.makedirs(saved.root(self.db))
        name = "20261228T100000Z-abcdef"
        try:
            os.symlink(outside, os.path.join(saved.root(self.db), name))
        except OSError:
            self.skipTest("no permission to create links here")
        with open(os.path.join(outside, "f"), "w") as fh:
            fh.write("mine")
        old = time.time() - 1.5 * saved.STILL_WRITING_S
        os.utime(outside, (old, old))
        with self.conn:
            self.conn.execute("INSERT INTO sources(path, sha256, imported_at) VALUES (?, 'x', 'y')", (f"x.db.evidence/{name}/f",))
        self.assertEqual(saved.leftovers(self.conn, self.db), ([], 0))
        self.add("one.jsonl", event())
        with self.conn:   # an incident whose file claims to be behind the link
            self.conn.execute("UPDATE sources SET path = ?", (f"x.db.evidence/{name}/f",))
        self.assertEqual(saved.delete(self.conn, self.db, "b", "s"), (1, 0, []))
        self.assertEqual(os.listdir(outside), ["f"])

    def test_other_folders_beside_the_copies_are_left_alone(self):
        for name in ("my-notes", "20261228T100000Z-abcdef.old"):
            path = os.path.join(saved.root(self.db), name)
            os.makedirs(path)
            os.utime(path, (1, 1))
        self.assertEqual(saved.leftovers(self.conn, self.db), ([], 0))
        self.assertEqual(saved.delete_leftovers(self.conn, self.db), (0, []))
        self.assertEqual(len(self.folders()), 2)

    def test_a_copy_that_cannot_be_deleted_is_named_and_not_counted(self):
        self.add("one.jsonl", event())
        self.add("one.jsonl", event())   # a leftover
        self.add("two.jsonl", event("c"))
        with mock.patch.object(saved.shutil, "rmtree"):   # as when another program holds the file open on Windows
            events, folders, left = saved.delete(self.conn, self.db, "c", "s")
            self.assertEqual((events, folders, len(left)), (1, 0, 1))
            self.assertTrue(os.path.isdir(left[0]))
            for f in self.folders():
                os.utime(os.path.join(saved.root(self.db), f), (1, 1))
            deleted, left = saved.delete_leftovers(self.conn, self.db)
            self.assertEqual((deleted, len(left)), (0, 2))

    def test_an_incident_without_copies(self):
        path = os.path.join(self.tmp.name, "e.jsonl")
        with open(path, "w") as fh:
            fh.write(json.dumps(event()) + "\n")
        importer.import_file(self.conn, path)   # `nir import` reads the file where it is
        self.assertEqual([(i.folders, i.bytes) for i in saved.incidents(self.conn, self.db)], [([], 0)])
        self.assertEqual(saved.delete(self.conn, self.db, "b", "s"), (1, 0, []))
        self.assertTrue(os.path.exists(path))

    def test_copies_without_an_incident_are_offered_only_when_nobody_can_be_writing_them(self):
        self.add("one.jsonl", event())
        self.add("one.jsonl", event())   # the same content: the second copy is used by nothing
        self.assertEqual(saved.leftovers(self.conn, self.db)[0], [])
        for f in self.folders():
            old = time.time() - 1.5 * saved.STILL_WRITING_S
            os.utime(os.path.join(saved.root(self.db), f), (old, old))
        folders, size = saved.leftovers(self.conn, self.db)
        self.assertEqual(len(folders), 1)
        self.assertGreater(size, 0)
        self.assertEqual(saved.delete_leftovers(self.conn, self.db), (1, []))
        self.assertEqual(len(self.folders()), 1)

    def test_viewer_does_not_start_without_a_place_for_its_file(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["--db", os.path.join(self.tmp.name, "nowhere", "x.db"), "serve"]), 2)
        self.assertIn("does not exist", err.getvalue())

    def test_sizes_in_words(self):
        self.assertEqual([saved.human(n) for n in (0, 1, 2048, 1 << 20, 5 << 20, 1 << 30, 3 << 30)],
                         ["0 KB", "1 KB", "2 KB", "1.0 MB", "5.0 MB", "1.00 GB", "3.00 GB"])

    def test_command_line_asks_before_it_deletes(self):
        self.add("one.jsonl", event())
        self.conn.close()

        def run(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = cli.main(["--db", self.db, *args])
            return code, out.getvalue()
        self.assertIn("b / s: 1 events", run("data")[1])
        code, text = run("delete", "--branch", "b", "--service", "s")
        self.assertEqual(code, 0)
        self.assertIn("nothing was deleted", text)
        self.assertEqual(run("delete", "--branch", "b")[0], 2)
        self.assertEqual(run("delete", "--branch", "b", "--service", "s", "--yes")[0], 0)
        self.assertNotIn("b / s", run("data")[1])


class Damaged(unittest.TestCase):
    def test_a_damaged_file_is_not_kept_open(self):
        """Seen on Windows: the file could not be deleted or replaced while Stallmark was running."""
        opened, real = [], sqlite3.connect
        self.addCleanup(setattr, sqlite3, "connect", real)
        sqlite3.connect = lambda *a, **k: opened.append(real(*a, **k)) or opened[-1]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.db")
            with open(path, "wb") as fh:
                fh.write(b"this is not a database" * 500)
            with self.assertRaises(sqlite3.DatabaseError):
                store.connect(path)
            with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                opened[0].execute("SELECT 1")


class Page(Saved):
    """The same through the viewer. Inherits the fixtures; the tests above run once more, which is cheap."""
    def setUp(self):
        super().setUp()
        self.add("one.jsonl", event(branch="<b>x</b>"))
        self.srv = web.bind(self.db, port=0)
        self.addCleanup(self.srv.server_close)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"


for _name in [n for n in dir(Saved) if n.startswith("test_")]:   # keep only the page's own tests in Page
    setattr(Page, _name, None)


class SavedPage(Page):
    def open(self, path, form=None, **headers):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base + path, data, headers)) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def token(self):
        return re.search(r"name='token' value='([^']+)'", self.open("/data")[1])[1]

    def test_delete_asks_first_and_then_deletes(self):
        page = self.open("/data")[1]
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertNotIn("<b>x</b>", page)
        form = {"token": self.token(), "branch": "<b>x</b>", "service": "s"}
        code, question = self.open("/delete", form)
        self.assertEqual(code, 200)
        self.assertIn("for good?", question)
        self.assertEqual(len(saved.incidents(self.conn, self.db)), 1)
        self.assertIn("Deleted.", self.open("/delete", {**form, "sure": "1"})[1])
        self.assertEqual(saved.incidents(self.conn, self.db), [])
        self.assertIn("Nothing is saved yet.", self.open("/data")[1])
        self.assertEqual(self.open("/delete", {**form, "sure": "1"})[0], 404)

    def test_delete_needs_the_token_and_this_page(self):
        form = {"branch": "<b>x</b>", "service": "s", "sure": "1"}
        self.assertEqual(self.open("/delete", form)[0], 403)
        self.assertEqual(self.open("/delete", {**form, "token": self.token()}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.open("/delete?token=" + self.token())[0], 404)   # never with a link
        self.assertEqual(len(saved.incidents(self.conn, self.db)), 1)

    def test_a_site_that_points_its_name_here_gets_nothing(self):
        """DNS rebinding: the request arrives here, but it carries the site's own name."""
        port = self.srv.server_address[1]
        for host in ("evil.example", f"evil.example:{port}", "localhost.evil.example", "127.0.0.1.evil.example", "[::1", "a b"):
            for path, form in (("/", None), ("/data", None), ("/api/timeline?branch=b&service=s", None), ("/delete", {})):
                code, body = self.open(path, form, Host=host)
                self.assertEqual((code, "token" in body), (421, False), (host, path))
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", "LOCALHOST", "[::1]:8765", "192.168.1.5:8765"):
            self.assertEqual(self.open("/data", Host=host)[0], 200, host)

    def test_a_damaged_database_gets_a_page_and_not_a_dead_connection(self):
        self.conn.close()
        token = self.token()
        with open(self.db, "wb") as fh:
            fh.write(b"this is not a database" * 500)
        for path, form in (("/", None), ("/data", None), ("/compare", None), ("/example", {"token": token}),
                           ("/delete", {"token": token, "branch": "b", "service": "s"})):
            code, body = self.open(path, form)
            self.assertEqual(code, 500, path)
            self.assertIn("The saved data could not be read", body)
        self.assertEqual(self.open("/learn")[0], 200)

    def test_a_name_given_with_host_is_accepted(self):
        self.assertTrue(web._addressed_here("nir.lan:8765", "nir.lan"))
        self.assertFalse(web._addressed_here("nir.lan:8765", "127.0.0.1"))


if __name__ == "__main__":
    unittest.main()
