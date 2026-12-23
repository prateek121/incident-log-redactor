"""Verify the review copy stays separate from the support ticket."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
LOG = ROOT / "examples/support-ticket.log.txt"
COUNTS = ROOT / "examples/har-counts.json"


class TicketTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "private-destination"

    def run_tool(self, data=None, source=LOG):
        return subprocess.run([sys.executable, ROOT / "tool.py", source, self.out,
                               "--har-summary", COUNTS if data is None else "-"],
                              input=data, capture_output=True, text=True, timeout=10)

    def test_ticket_and_review_copy(self):
        for data in (None, COUNTS.read_text()):
            result = self.run_tool(data)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), {
                "human_review_required": True, "har": json.loads(COUNTS.read_text()),
                "log": {"lines": 4, "lines_changed": 2}})
            self.assertNotIn("private-", result.stdout)
            self.assertNotIn("local-only", result.stdout)
            copy = self.out.read_text()
            self.assertNotIn("private-", copy)
            self.assertIn("local-only-manual-review", copy)
            self.out.unlink()

    def test_reject_raw_capture_and_malformed_counts(self):
        counts = json.loads(COUNTS.read_text())
        for data in ("", '{"log":{"entries":["private-data"]}}', "null", "{}",
                     '{"entries": 2, ' + COUNTS.read_text()[1:],
                     json.dumps({k: v for k, v in counts.items() if k != "fragment"}),
                     json.dumps(dict(counts, url="private-value")),
                     json.dumps(dict(counts, entries=True)), json.dumps(dict(counts, query=-1)),
                     json.dumps(dict(counts, fragment=3)), json.dumps(dict(counts, cookies="1"))):
            result = self.run_tool(data)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("private-", result.stderr)
            self.assertFalse(self.out.exists())

    def test_redaction_errors_never_emit_ticket_or_path(self):
        invalid = self.out.parent / "private-source"
        for contents in (None, b"bad-utf8\xff", b"valid"):
            if contents:
                invalid.write_bytes(contents)
            if contents == b"valid":
                self.out.write_text("existing")
            result = self.run_tool(source=invalid)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("private-", result.stderr)
            if contents == b"valid":
                self.assertEqual(self.out.read_text(), "existing")
            else:
                self.assertFalse(self.out.exists())
