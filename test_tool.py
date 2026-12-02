from pathlib import Path
import os
import tempfile
import subprocess
import sys
import unittest

from tool import redact


class RedactionTests(unittest.TestCase):
    def test_authorization(self):
        self.assertEqual(redact("Authorization: Bearer dummy\n"), "Authorization: Bearer [REDACTED]\n")

    def test_json_and_query(self):
        result = redact('{"password": "dummy phrase"} /path?api_key=dummy&detail=yes')
        self.assertNotIn("dummy", result)
        self.assertIn("detail=yes", result)
        self.assertEqual(result.count("[REDACTED]"), 2)

    def test_standalone_token(self):
        self.assertEqual(redact("prefix ghp_" + "x" * 24), "prefix [REDACTED]")

    def test_benign_line(self):
        self.assertEqual(redact("status=200\r\n"), "status=200\r\n")

    def test_invalid_utf8_and_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            out = Path(tmp) / "out"
            source.write_bytes(b"invalid\xff")
            command = [sys.executable, str(Path(__file__).with_name("tool.py")), str(source), str(out)]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
            self.assertFalse(out.exists())
            out.write_text("existing")
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
            self.assertEqual(out.read_text(), "existing")

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_output_private_even_with_permissive_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input"
            source.write_text("routine event")
            out = Path(tmp) / "review"
            subprocess.run([sys.executable, str(Path(__file__).with_name("tool.py")),
                            str(source), str(out)], umask=0, check=True)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
