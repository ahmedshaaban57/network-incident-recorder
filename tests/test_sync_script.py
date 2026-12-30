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

    def sync(self, online="$true", quiet=False):
        # A function named like the cmdlet stands in for the internet check.
        command = (f"function global:Test-NetConnection {{ {online} }}; & '{SCRIPT}' -RepoPath '{self.laptop}' "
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


if __name__ == "__main__":
    unittest.main()
