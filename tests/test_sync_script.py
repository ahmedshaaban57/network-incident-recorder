"""scripts/windows/nir-sync.ps1 against a local "GitHub": the lock file and the fast-forward rules.

Needs PowerShell (powershell.exe on Windows, or pwsh); skipped where there is none.
"""
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "windows" / "nir-sync.ps1"
POWERSHELL = os.environ.get("NIR_PWSH") or shutil.which("powershell") or shutil.which("pwsh")


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@unittest.skipUnless(POWERSHELL and shutil.which("git"), "needs PowerShell and git")
class SyncScript(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.cloud, self.laptop = root / "cloud", root / "laptop"
        (self.cloud / "nir").mkdir(parents=True)
        (self.cloud / "nir" / "__init__.py").write_text("")
        (self.cloud / ".gitignore").write_text(".nir-sync/\n")
        git(self.cloud, "init", "-q", "-b", "cloud-dev")
        self.commit("first")
        subprocess.run(["git", "clone", "-q", str(self.cloud), str(self.laptop)], check=True, capture_output=True)
        self.state = self.laptop / ".nir-sync"
        self.state.mkdir()
        self.lock = self.state / "sync.lock"

    def commit(self, text):
        (self.cloud / "file.txt").write_text(text)
        git(self.cloud, "add", "-A")
        git(self.cloud, "commit", "-q", "-m", text)

    def sync(self, online="$true", quiet=False, before=""):
        # A function named like the cmdlet stands in for the internet check.
        command = (f"{before}function global:Test-NetConnection {{ {online} }}; & '{SCRIPT}' -RepoPath '{self.laptop}' "
                   f"-ExpectedRemote 'cloud$' {'-Quiet' if quiet else ''}; exit $LASTEXITCODE")
        run = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                             capture_output=True, text=True, timeout=120)
        return run.returncode, run.stdout + run.stderr

    def test_update_then_up_to_date(self):
        self.commit("second")
        code, out = self.sync()
        self.assertEqual(code, 0, out)
        self.assertIn("UPDATED: fast-forwarded 1", out)
        self.assertEqual((self.laptop / "file.txt").read_text(), "second")
        self.assertFalse(self.lock.exists())
        code, out = self.sync()
        self.assertIn("UP TO DATE", out)

    def test_lock_of_a_closed_window_does_not_block(self):
        gone = subprocess.Popen(["git", "--version"], stdout=subprocess.DEVNULL)
        gone.wait()
        self.lock.write_text(str(gone.pid))
        self.commit("second")
        code, out = self.sync()
        self.assertEqual(code, 0, out)
        self.assertIn("Removed the lock of an earlier sync", out)
        self.assertIn("UPDATED", out)

    def test_reused_process_id_does_not_block(self):
        self.lock.write_text(str(os.getpid()))  # this process started after the lock was "written"
        old = time.time() - 20 * 60
        os.utime(self.lock, (old, old))
        code, out = self.sync()
        self.assertIn("UP TO DATE", out)

    def test_running_sync_blocks_with_a_plain_message(self):
        self.lock.write_text(str(os.getpid()))
        self.commit("second")
        code, out = self.sync()
        self.assertEqual(code, 10, out)
        self.assertIn("another sync is running right now", out)
        self.assertIn("Wait one minute", out)
        self.assertEqual(self.lock.read_text(), str(os.getpid()))
        self.assertEqual((self.laptop / "file.txt").read_text(), "first")

    def test_unexpected_error_releases_the_lock(self):
        (self.state / "last-success.txt").mkdir()  # writing the success file now fails
        code, out = self.sync()
        self.assertEqual(code, 1, out)
        self.assertIn("ERROR: unexpected problem", out)
        self.assertFalse(self.lock.exists())

    def test_offline_and_local_changes_change_nothing(self):
        self.commit("second")
        self.assertIn("OFFLINE", self.sync(online="$false")[1])
        (self.laptop / "file.txt").write_text("mine")
        code, out = self.sync()
        self.assertEqual(code, 7, out)
        self.assertEqual((self.laptop / "file.txt").read_text(), "mine")
        self.assertFalse(self.lock.exists())

    def half_update(self, marked, lock=True):
        """What a stopped update leaves: new files on disk, git's records still at the old commit."""
        (self.cloud / "added.txt").write_text("new file")
        self.commit("second")
        git(self.laptop, "fetch", "-q")
        (self.laptop / "file.txt").write_text("second")
        (self.laptop / "added.txt").write_text("new file")
        if lock:
            (self.laptop / ".git" / "index.lock").write_text("")
        if marked:
            head = subprocess.run(["git", "-C", str(self.cloud), "rev-parse", "HEAD"], capture_output=True, text=True)
            (self.state / "updating.txt").write_text(head.stdout)

    def clean(self):
        run = subprocess.run(["git", "-C", str(self.laptop), "status", "--porcelain"], capture_output=True, text=True)
        return run.returncode == 0 and not run.stdout

    def test_stopped_update_is_finished_by_the_next_sync(self):
        for marked in (False, True):
            with self.subTest(marked=marked):
                self.setUp()
                self.half_update(marked)
                code, out = self.sync()
                self.assertEqual(code, 0, out)
                self.assertIn("Finished an update that had stopped", out)
                self.assertIn("UP TO DATE", out)
                self.assertTrue(self.clean())
                self.assertFalse((self.state / "updating.txt").exists())

    def test_stopped_update_with_some_files_still_old(self):
        self.half_update(True)
        (self.laptop / "added.txt").unlink()
        (self.laptop / "file.txt").write_text("first")
        self.commit("third")   # and GitHub has moved on since
        code, out = self.sync()
        self.assertIn("UPDATED", out)
        self.assertEqual((self.laptop / "file.txt").read_text(), "third")
        self.assertEqual((self.laptop / "added.txt").read_text(), "new file")
        self.assertTrue(self.clean())

    def test_stopped_update_never_replaces_the_users_own_text(self):
        for name in ("file.txt", "added.txt"):
            for marked in (False, True):
                with self.subTest(name=name, marked=marked):
                    self.setUp()
                    self.half_update(marked, lock=False)
                    (self.laptop / name).write_text("mine")
                    code, out = self.sync()
                    self.assertIn(code, (7, 9), out)
                    self.assertEqual((self.laptop / name).read_text(), "mine")

    def test_git_stopping_in_the_middle_is_repaired_at_once(self):
        self.commit("second")
        # Stands in for the failure seen on Windows: new files, old records, a leftover lock, an error.
        fake = (f"$global:real = (Get-Command git -CommandType Application | Select-Object -First 1).Source; "
                f"function global:git {{ if ($args -contains 'merge') {{ "
                f"[IO.File]::WriteAllText('{self.laptop / 'file.txt'}', 'second'); "
                f"[IO.File]::WriteAllText('{self.laptop / '.git' / 'index.lock'}', ''); "
                f"$global:LASTEXITCODE = 1; 'unable to write new index file' }} else {{ & $global:real @args }} }}; ")
        code, out = self.sync(before=fake)
        self.assertEqual(code, 0, out)
        self.assertIn("UPDATED: fast-forwarded 1", out)
        self.assertTrue(self.clean())


if __name__ == "__main__":
    unittest.main()
