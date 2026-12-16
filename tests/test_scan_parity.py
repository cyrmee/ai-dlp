"""The Rust scan engine (aidlp_scan) against the Python scanner.

Run: AI_DLP_LIB_DIR=scan/dist AI_DLP_REQUIRE_SCAN=1 python3 -I tests/test_scan_parity.py
(scan/build.py --features parity builds the module). Without the module these tests are
skipped, unless AI_DLP_REQUIRE_SCAN=1, which makes its absence a failure."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan_cases import dlp, require_module, use_parity_key, PARITY_KEY  # noqa: E402


class MarkerParity(unittest.TestCase):
    def setUp(self):
        self.mod = require_module()
        self.key = PARITY_KEY
        keeper = use_parity_key()
        keeper.__enter__()
        self.addCleanup(keeper.__exit__, None, None, None)

    def test_version_matches(self):
        self.assertEqual(self.mod.VERSION, dlp.VERSION)

    def test_fingerprint_parity(self):
        for v in ["Zebra7731", "ሰላም", "\ud83d", "a\udcffb", "x" * 5000]:
            self.assertEqual(self.mod._parity.fingerprint(self.key, dlp._utf8(v)), dlp.fingerprint(v))

    def test_placeholder_parity(self):
        for ids in (False, True):
            dlp.MARKER_IDS = ids
            for rule, v in [("known-secret", "Zebra7731"), ("aws-access-token", "AKIA" + "Q" * 16), ("x", None)]:
                self.assertEqual(self.mod._parity.placeholder(self.key, ids, rule, None if v is None else dlp._utf8(v)),
                                 dlp.placeholder(rule, v))

    def test_engine_constructor(self):
        self.mod.Engine(self.key, True, ["gitleaks"], 2, 1 << 30)
        self.mod.Engine(self.key, False, ["gitleaks"], 1, 1 << 20, 5.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
