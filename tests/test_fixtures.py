"""End-to-end read-only scans of the bundled fixtures."""

import contextlib
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import cileak  # noqa: E402

FIXTURES = os.path.join(HERE, "..", "fixtures")


def scan(name):
    """Return (exit code, list of finding dicts) for fixtures/<name>."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cileak.main(["scan", os.path.join(FIXTURES, name), "--json"])
    return code, json.loads(buf.getvalue())["findings"]


def severities(findings):
    return [f["severity"] for f in findings]


class FixtureTests(unittest.TestCase):
    def test_probe6404(self):
        code, findings = scan("probe6404")
        self.assertEqual(code, 1)
        self.assertGreaterEqual(severities(findings).count("CRITICAL"), 1)
        self.assertTrue(any("203.0.113.15" in f["sink"] for f in findings))

    def test_encoded_log(self):
        code, findings = scan("encoded-log")
        self.assertEqual(code, 1)
        self.assertGreaterEqual(severities(findings).count("HIGH"), 2)
        self.assertNotIn("CRITICAL", severities(findings))

    def test_called_script(self):
        code, findings = scan("called-script")
        self.assertEqual(code, 1)
        files = {f["file"] for f in findings}
        self.assertIn("scripts/exfil.py", files)
        self.assertIn("internal/zz_probe_test.go", files)

    def test_artifact(self):
        code, findings = scan("artifact")
        self.assertEqual(code, 0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")

    def test_clean(self):
        code, findings = scan("clean")
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])

    def test_benign_encoder(self):
        code, findings = scan("benign-encoder")
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])

    def test_tojson_count(self):
        code, findings = scan("tojson-count")
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
