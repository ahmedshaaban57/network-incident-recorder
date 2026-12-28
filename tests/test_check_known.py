"""The weekly hard-test job fails only on failures that are not documented (tests/hard/check_known.py)."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tests.hard import check_known  # noqa: E402


class CheckKnown(unittest.TestCase):
    def _dir(self, lab_runs, data_cases):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "lab.json"), "w") as fh:
            json.dump({"runs": lab_runs}, fh)
        with open(os.path.join(d, "data.json"), "w") as fh:
            json.dump({"cases": data_cases}, fh)
        return d

    def test_documented_failures_pass_and_new_ones_fail(self):
        known = [{"scenario": "synloss", "client": "chrome", "rep": "1", "status": "FAIL", "checks": []}]
        new = [{"scenario": "dns300", "client": "curl", "rep": "1", "status": "FAIL",
                "checks": [{"name": "blame", "ok": False, "detail": "nir blames tcp"}]}]
        data = [{"group": "public-truncated", "id": "x", "status": "FAIL", "detail": "d"}]
        self.assertEqual(check_known.unexpected(self._dir(known, [])), [])
        bad = check_known.unexpected(self._dir(known + new, data))
        self.assertEqual(len(bad), 2)
        self.assertIn("blame: nir blames tcp", bad[0])
        self.assertIn("public-truncated x", bad[1])   # bug T1 is fixed: it is not an accepted failure any more

    def test_missing_results_is_a_failure(self):
        self.assertTrue(check_known.unexpected(tempfile.mkdtemp()))


if __name__ == "__main__":
    unittest.main()
