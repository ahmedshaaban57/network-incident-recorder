"""The version on the page, opening a second time, and the desktop icon script."""
import contextlib
import io
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from nir import version, web
from test_sync_script import POWERSHELL

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts" / "windows"


class Commit(unittest.TestCase):
    def test_loose_packed_detached_and_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            git = Path(tmp, ".git")
            self.assertEqual(version.commit(tmp), "")
            (git / "refs" / "heads").mkdir(parents=True)
            (git / "HEAD").write_text("ref: refs/heads/cloud-dev\n")
            (git / "packed-refs").write_text("# pack-refs\n" + "b" * 40 + " refs/heads/cloud-dev\n")
            self.assertEqual(version.commit(tmp), "bbbbbbb")
            (git / "refs" / "heads" / "cloud-dev").write_text("a" * 40 + "\n")   # newer than the packed one
            self.assertEqual(version.commit(tmp), "aaaaaaa")
            (git / "HEAD").write_text("c" * 40 + "\n")
            self.assertEqual(version.commit(tmp), "ccccccc")
            (git / "HEAD").write_text("nonsense")
            self.assertEqual(version.commit(tmp), "")


class SecondStart(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = os.path.join(tmp.name, "a.db")
        self.srv = web.bind(self.db, port=0)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def test_same_database_opens_the_running_page(self):
        with mock.patch.object(web.webbrowser, "open") as browser, contextlib.redirect_stdout(io.StringIO()) as out:
            web.serve(self.db, port=self.port, open_browser=True)
        browser.assert_called_once_with(f"http://127.0.0.1:{self.port}/")
        self.assertIn("already open", out.getvalue())

    def test_other_database_is_another_program(self):
        self.assertEqual(web.already_open(self.db + "2", self.port, tries=1), ("", ""))

    def test_older_version_is_not_reused(self):
        with mock.patch.object(version, "LABEL", "newer"), mock.patch.object(web, "bind", side_effect=OSError("stop here")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            url, running = web.already_open(self.db, self.port, tries=1)
            self.assertTrue(url)
        self.assertEqual(running, "newer")   # the server answers with what it runs; serve() compares that
        with mock.patch.object(web, "already_open", return_value=("http://127.0.0.1:1/", "old")), \
                mock.patch.object(web, "bind", side_effect=OSError("stop here")), contextlib.redirect_stderr(err), \
                self.assertRaises(OSError):
            web.serve(self.db, port=self.port, open_browser=True)
        self.assertIn("older Stallmark (version old) is still running", err.getvalue())


@unittest.skipUnless(POWERSHELL, "needs PowerShell")
class DesktopIcon(unittest.TestCase):
    """On Windows the real shortcut object is used; elsewhere a stand-in that writes the fields to the file."""
    FAKE = """
function global:New-Object { param($ComObject)
  $shell = [pscustomobject]@{}
  $shell | Add-Member ScriptMethod CreateShortcut { param($p)
    $s = [pscustomobject]@{ Path=$p; TargetPath=''; WorkingDirectory=''; IconLocation=''; Description='' }
    if (Test-Path -LiteralPath $p) { $s.TargetPath = (Get-Content -LiteralPath $p)[0] }
    $s | Add-Member ScriptMethod Save { Set-Content -LiteralPath $this.Path -Value $this.TargetPath, $this.WorkingDirectory, $this.IconLocation }
    $s }
  $shell }
"""

    def run_script(self, *args):
        command = ("" if os.name == "nt" else self.FAKE) + f"& '{SCRIPTS / 'desktop-icon.ps1'}' {' '.join(args)}; exit $LASTEXITCODE"
        run = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], capture_output=True, text=True, timeout=120)
        return run.returncode, run.stdout + run.stderr

    def test_make_twice_and_remove(self):
        with tempfile.TemporaryDirectory(prefix="desk top ") as desk:
            link = Path(desk, "Stallmark.lnk")
            for _ in range(2):
                code, out = self.run_script("-Folder", f"'{desk}'")
                self.assertEqual(code, 0, out)
                self.assertTrue(link.exists())
            if os.name != "nt":
                target, folder, icon = link.read_text().splitlines()
                self.assertTrue(target.endswith("START_NIR.bat") and os.path.exists(target))
                self.assertEqual(Path(folder), SCRIPTS.parent.parent)
                self.assertTrue(icon.endswith("stallmark.ico,0"))
            self.assertEqual(self.run_script("-Folder", f"'{desk}'", "-Remove")[0], 0)
            self.assertFalse(link.exists())

    def test_no_desktop_is_said(self):
        code, out = self.run_script("-Folder", "'/no/such/folder'")
        self.assertEqual(code, 1)
        self.assertIn("no icon was made", out)


if __name__ == "__main__":
    unittest.main()
