from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import mathlint


class TestMathlint(unittest.TestCase):
    def test_ml001_pep3131_collision_and_clean_twin(self) -> None:
        # Bad: straight phi (U+03D5) and loopy phi (U+03C6) fold to the same NFKC identifier.
        bad = "\u03d5 = 1\n\u03c6 = 2\n"
        findings = mathlint.scan_python_file(Path("bad.py"), bad)
        rules = [f.rule for f in findings]
        self.assertIn("ML001-PEP3131-COLLISION", rules)

        # Clean twin: single consistent Unicode identifier does not collide.
        clean = "\u03c6 = 1\nprint(\u03c6)\n"
        self.assertEqual(mathlint.scan_python_file(Path("clean.py"), clean), [])

    def test_ml002_homograph_id_and_clean_twin(self) -> None:
        # Bad: Cyrillic 'a' (U+0430) inside an identifier.
        bad = "v\u0430lue = 42\n"
        findings = mathlint.scan_python_file(Path("bad.py"), bad)
        self.assertEqual([f.rule for f in findings], ["ML002-HOMOGRAPH-ID"])

        # Clean twin: ASCII identifier.
        clean = "value = 42\n"
        self.assertEqual(mathlint.scan_python_file(Path("clean.py"), clean), [])

    def test_ml003_invisible_math_op_and_clean_twin(self) -> None:
        # Bad: U+2062 INVISIBLE TIMES and U+202E RIGHT-TO-LEFT OVERRIDE.
        bad = "x = a\u2062b\n# \u202e\n"
        findings = mathlint.scan_generic_text(Path("bad.md"), bad)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule == "ML003-INVISIBLE-OP" for f in findings))

        # Every one of the nine bidirectional controls of CVE-2021-42574 is caught, one line each.
        nine = "".join(f"x{c}y\n" for c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
        self.assertEqual(len(mathlint.scan_generic_text(Path("bidi.md"), nine)), 9)

        # Clean twin: standard ASCII/Unicode math operators.
        clean = "x = a * b\n"
        self.assertEqual(mathlint.scan_generic_text(Path("clean.md"), clean), [])

    def test_ml004_si_ambiguity_and_clean_twin(self) -> None:
        # Flagged: '10 Ms' (the megasecond, most often a slip for 'ms') and '5.0 M s' (no SI symbol).
        bad = "Latency 10 Ms and interval 5.0 M s.\n"
        findings = mathlint.scan_generic_text(Path("bad.tex"), bad, check_si=True)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule == "ML004-SI-AMBIGUITY" for f in findings))

        # Clean twin: 'ms' (millisecond) and 'm s' (metre second, a well-formed product).
        clean = "Latency 10 ms and impulse density 5.0 m s.\n"
        self.assertEqual(mathlint.scan_generic_text(Path("clean.tex"), clean, check_si=True), [])

    def test_ml000_unreadable_is_reported_and_clean_twin(self) -> None:
        # An unterminated triple-quoted string stops the tokenizer: reported, not passed as clean.
        findings = mathlint.scan_python_file(Path("broken.py"), 'x = """never closed\n')
        self.assertEqual([f.rule for f in findings], ["ML000-UNREADABLE"])
        self.assertEqual(mathlint.scan_python_file(Path("fine.py"), 'x = """closed"""\n'), [])

    def test_declared_encoding_is_read_and_undecodable_file_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # A valid PEP 263 Latin-1 file is read in its declared encoding: inspected, clean.
            (root / "latin.py").write_bytes(b"# -*- coding: latin-1 -*-\n# caf\xe9\nx = 1\n")
            buf = StringIO()
            with redirect_stdout(buf):
                rc = mathlint.main(["--json", str(root)])
            payload = json.loads(buf.getvalue())
            self.assertEqual((rc, payload["scanned_files"], payload["unreadable_files"]), (0, 1, 0))
            # Twin: the same bytes with no declaration cannot be read as UTF-8; reported, not passed as clean.
            (root / "bare.md").write_bytes(b"caf\xe9\n")
            buf = StringIO()
            with redirect_stdout(buf):
                rc = mathlint.main(["--json", str(root)])
            payload = json.loads(buf.getvalue())
            self.assertEqual((rc, payload["unreadable_files"], payload["attempted_files"]), (1, 1, 2))
            self.assertEqual(payload["findings"][0]["rule"], "ML000-UNREADABLE")

    def test_cli_json_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("alpha = 1\n", encoding="utf-8")
            buf = StringIO()
            with redirect_stdout(buf):
                rc_clean = mathlint.main(["--json", str(root)])
            self.assertEqual(rc_clean, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["scanned_files"], 1)
            self.assertEqual(payload["finding_count"], 0)

            (root / "bad.md").write_text("Wait 3 Ms\n", encoding="utf-8")
            buf = StringIO()
            with redirect_stdout(buf):
                rc_bad = mathlint.main(["--json", str(root)])
            self.assertEqual(rc_bad, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["scanned_files"], 2)
            self.assertEqual(payload["finding_count"], 1)
            self.assertEqual(payload["findings"][0]["rule"], "ML004-SI-AMBIGUITY")


if __name__ == "__main__":
    unittest.main()
