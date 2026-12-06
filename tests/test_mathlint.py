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

        # Clean twin: standard ASCII/Unicode math operators.
        clean = "x = a * b\n"
        self.assertEqual(mathlint.scan_generic_text(Path("clean.md"), clean), [])

    def test_ml004_si_ambiguity_and_clean_twin(self) -> None:
        # Bad: '10 Ms' (megaseconds vs meter-seconds) and '5.0 M s'.
        bad = "Duration 10 Ms and torque 5.0 M s.\n"
        findings = mathlint.scan_generic_text(Path("bad.tex"), bad, check_si=True)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule == "ML004-SI-AMBIGUITY" for f in findings))

        # Clean twin: lowercase 'ms' and 'm s'.
        clean = "Duration 10 ms and spacing 5.0 m s.\n"
        self.assertEqual(mathlint.scan_generic_text(Path("clean.tex"), clean, check_si=True), [])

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
