"""Tests the Python side only, using stand-in programs instead of the Flex binary."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from app.scanner import ScannerError, group_lines, scan_file

GOOD = {"seq": 1, "type": "WORD", "lexeme": "a", "line": 1, "column": 1}


class RunnerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.log = self.folder / "in.log"
        self.log.write_bytes(b"a\r\n\nb \xff\n")

    def stub(self, body):
        path = self.folder / "stub"
        path.write_text(f"#!{sys.executable}\nimport sys, time\n{body}\n")
        path.chmod(0o755)
        return path

    def printing(self, *rows):
        return self.stub(f"print({chr(10).join(rows)!r})")

    def fails(self, message, **kwargs):
        with self.assertRaisesRegex(ScannerError, message):
            scan_file(self.log, **kwargs)

    def test_parses_tokens(self):
        tokens = scan_file(self.log, binary=self.printing(json.dumps(GOOD)))
        self.assertEqual((tokens[0].type, tokens[0].lexeme), ("WORD", "a"))

    def test_not_json(self):
        self.fails("not JSON", binary=self.printing("debug: hello"))

    def test_missing_field(self):
        self.fails("invalid", binary=self.printing('{"seq": 1}'))

    def test_wrong_sequence(self):
        self.fails("invalid", binary=self.printing(json.dumps({**GOOD, "seq": 2})))

    def test_nonzero_exit(self):
        self.fails("failed", binary=self.stub("sys.exit(2)"))

    def test_timeout(self):
        self.fails("timed out", binary=self.stub("time.sleep(5)"), timeout=0.5)

    def test_not_built(self):
        self.fails("not built", binary=self.folder / "missing")

    def test_size_limit(self):
        self.fails("size limit", max_bytes=1)

    def test_group_lines_keeps_original_text(self):
        tokens = scan_file(self.log, binary=self.printing(json.dumps(GOOD)))
        rows = list(group_lines(self.log, tokens))
        self.assertEqual([(n, text, len(found)) for n, text, found in rows],
                         [(1, "a", 1), (3, "b \ufffd", 0)])


if __name__ == "__main__":
    unittest.main()
