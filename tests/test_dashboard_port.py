import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request

from helpers import ROOT
from nir.web import bind


class PortInUseTest(unittest.TestCase):
    """Another program on 8765 (field report: an old "dir3" tool) must not hide the nir dashboard."""

    def test_busy_port_moves_to_next_free_port(self):
        other = socket.socket()
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        busy = other.getsockname()[1]
        db = os.path.join(tempfile.mkdtemp(), "x.db")
        try:
            srv = bind(db, "127.0.0.1", busy, tries=20)
            try:
                self.assertNotEqual(srv.server_address[1], busy)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/healthz") as r:
                    self.assertEqual(json.load(r), {"ok": True, "app": "nir"})
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            other.close()

    def test_only_busy_ports_is_a_clear_error(self):
        other = socket.socket()
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        try:
            with self.assertRaises(OSError):
                bind(os.path.join(tempfile.mkdtemp(), "x.db"), "127.0.0.1", other.getsockname()[1], tries=1)
        finally:
            other.close()


class DefaultDbTest(unittest.TestCase):
    def test_nir_db_env_sets_default_database(self):
        d = tempfile.mkdtemp()
        db = os.path.join(d, "from-env.db")
        env = dict(os.environ, NIR_DB=db, PYTHONPATH=ROOT)
        out = subprocess.run([sys.executable, "-m", "nir", "summary", "--branch", "b", "--service", "s"],
                             cwd=tempfile.mkdtemp(), env=env, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(os.path.exists(db))


if __name__ == "__main__":
    unittest.main()
