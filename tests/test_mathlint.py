from __future__ import annotations

import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import mathlint


class TestMathlint(unittest.TestCase):
    def test_time_units_in_python_prose(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sample.py"
            src.write_text("duration = '2 Ms'  # 3 mHz\n"
                           "'4\tM\ts, 5\u202fMs, 6 ms'\n", encoding="utf-8")
            for args, positions in [
                ([], []),
                (["--python-time-units"], [(1, 15), (2, 4)]),
                (["--unit-case"], [(1, 15), (1, 24), (2, 4), (2, 11)]),
                (["--unit-case", "--python-time-units"], [(1, 15), (1, 24), (2, 4), (2, 11)]),
            ]:
                with self.subTest(args=args):
                    rc, result = self.report(*args, src)
                    self.assertEqual(rc, int(bool(positions)))
                    findings = result["findings"]
                    self.assertEqual(len(findings), len(positions))
                    for finding, (line, col) in zip(findings, positions):
                        self.assertEqual((finding["rule"], finding["line"]), ("ML004-SI-AMBIGUITY", line))
                        self.assertIn(f"at column {col}.", finding["message"])

    def test_unit_review_preserves_physical_positions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lines = ["x = '2 mHz'", "# 3 MW", "text = f'''{{braces}} 4 mHz {x}", "next −2.5e-3 MS'''"]
            (root / "sample.py").write_bytes(("\r\n".join(lines) + "\r\n").encode())
            (root / "paper.md").write_text("2 mW and 3 ms", encoding="utf-8")
            self.assertEqual(self.report(root)[0], 0)
            _, report = self.report("--unit-case", root)
            self.assertEqual((report["scanned_files"], report["finding_count"]), (2, 5))
            source = [f for f in report["findings"] if f["path"].endswith(".py")]
            for line, finding, unit in zip(lines, source, ["mHz", "MW", "mHz", "MS"]):
                self.assertIn(f"at column {line.index(unit) + 1}.", finding["message"])
            self.assertEqual([f["line"] for f in source], [1, 2, 3, 4])
            self.assertIn("−2.5e-3 MS", source[-1]["message"])

    def test_cross_file_normalization_keeps_verified_occurrences(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "a.py", root / "b.py"
            first.write_text("φ = 1\n", encoding="utf-8")
            second.write_text("text = f'{ϕ}'\n", encoding="utf-8")
            self.assertEqual(self.report(root)[0], 0)
            _, data = self.report("--cross-file", root, first)
            self.assertEqual((data["scanned_files"], data["finding_count"]), (2, 1))
            finding, = data["findings"]
            self.assertEqual((finding["path"], finding["line"]), (str(first), 1))
            self.assertEqual(finding["message"].count(f"{first}:1:1"), 1)
            self.assertIn(f"'ϕ' at {second}:1:11", finding["message"])
            second.write_text("ϕ = 2\nx = (\n", encoding="utf-8")
            _, partial = self.report("--cross-file", root)
            self.assertEqual(partial["unreadable_files"], 1)
            self.assertEqual({f["rule"][:5] for f in partial["findings"]}, {"ML000", "ML001"})
            second.write_text("φ = 2\n# ϕ\n", encoding="utf-8")
            self.assertEqual(self.report("--cross-file", root)[0], 0)

    def test_name_query_preserves_the_occurrence_that_supplies_a_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "phase.py"
            # Keep the dictionary, identifier count and computed values.
            # Exchange only the spellings in the two debug fields.
            for left, right in (("ϕ", "φ"), ("φ", "ϕ")):
                line = 'labels = f"é {{ϕ}} {' + left + '=} {' + right + '=}"'
                program = 'ϕ = 1\nφ = 2\nkeys = {"ϕ": 1, "φ": 2}\n' + line
                env = {}
                exec(program, env)
                self.assertEqual(env["labels"], "é {ϕ} " + left + "=2 " + right + "=2")
                self.assertEqual(len(env["keys"]), 2)
                source.write_text(program, encoding="utf-8")
                for query in ("ϕ", "φ"):
                    rc, out = self.report("--name", query, source)
                    self.assertEqual((rc, out["normalized"], out["finding_count"]), (1, "φ", 1))
                    self.assertEqual([(r["line"], r["column"], r["spelling"]) for r in out["occurrences"]],
                                     [(1, 1, "ϕ"), (2, 1, "φ"), (4, line.index(left+"=")+1, left),
                                      (4, line.index(right+"=")+1, right)])

    def test_complete_field_before_an_unfinished_expression(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root/"a.py", root/"b.py"
            a.write_text('f"{ϕ=}"\n# φ\n', encoding="utf-8")
            b.write_text('φ = 1\n', encoding="utf-8")
            rc, single = self.report("--name", "φ", a)
            self.assertEqual((rc, single["finding_count"]), (0, 0))
            self.assertEqual(single["occurrences"], [
                dict(path=str(a), line=1, column=4, spelling="ϕ")])
            self.assertEqual(self.report("--name", "ϕ", b)[0], 0)
            a.write_text('f"{ϕ=}"\nx = (\n', encoding="utf-8")
            rc, joint = self.report("--name", "φ", "--cross-file", a, root)
            self.assertEqual((rc, joint["unreadable_files"], joint["scanned_files"]), (1, 1, 1))
            self.assertEqual([r["rule"][:5] for r in joint["findings"]], ["ML000", "ML001"])
            self.assertEqual(joint["occurrences"], single["occurrences"] + [
                dict(path=str(b), line=1, column=1, spelling="φ")])
            a.write_text('f"ϕ {{ϕ}}"\n', encoding="utf-8")
            self.assertEqual(self.report("--name", "φ", a)[1]["occurrences"], [])

    def test_scope_units_and_partial_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root/"a.py", root/"b.py"
            signed = "-1,200 Ms"
            a.write_text(f'ϕ=1\n"""delay\n{signed}"""\n# 1e3 Ms\u200b\n', encoding="utf-8-sig")
            b.write_text("φ=2\nα_Α_mix=1\nmаth=3\n", encoding="utf-8")
            (root/"paper.md").write_text("1,500 Ms and 2.5e2 mHz", encoding="utf-8")
            self.assertEqual(self.report("--python-time-units", root)[1]["finding_count"], 6)
            rc, data = self.report("--cross-file", "--unit-case", root)
            self.assertEqual((rc, data["finding_count"]), (1, 8))
            alias = next(f for f in data["findings"] if f["rule"].startswith("ML001"))
            self.assertIn("b.py:1:1", alias["message"])
            self.assertEqual((alias["path"], alias["line"]), (str(a), 1))
            self.assertTrue(any(f["line"] == 3 and signed in f["message"] for f in data["findings"]))
            b.write_text("φ=2\nx=(\n", encoding="utf-8")
            partial = self.report("--cross-file", root)[1]
            self.assertEqual(partial["unreadable_files"], 1)
            self.assertTrue(any(f["rule"].startswith("ML001") for f in partial["findings"]))
            b.write_text("σ=1\nΩ=2\n# 15 µs 12 mW 1 mHz\n", encoding="utf-8")
            self.assertEqual(self.report(b)[0], 0)
            b.write_text("# \u200b\u200c\u200d\u2060\ufeff", encoding="utf-8-sig")
            self.assertEqual(self.report(b)[1]["finding_count"], 5)

    def report(self, *paths):
        output = StringIO()
        with redirect_stdout(output):
            rc = mathlint.main(["--json", *map(str, paths)])
        return rc, json.loads(output.getvalue())

    def test_empty_missing_partial_and_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(self.report(root)[0], 0)
            other = root / "plain.txt"
            other.write_text("x\u2061y", encoding="utf-8")
            for target in (root, other):
                rc, outside = self.report(target)
                self.assertEqual((rc, outside["attempted_files"], outside["unresolved_paths"]), (0, 0, []))
            rc, missing = self.report(root / "gone.py", root / "unlocated", root / "unlocated")
            self.assertEqual(rc, 1)
            self.assertEqual(missing["unresolved_paths"], [str(root / "unlocated")])
            self.assertEqual(missing["finding_count"], 2)
            self.assertEqual((missing["attempted_files"], missing["unreadable_files"]), (1, 1))
            (root / "ok.md").write_text("examined", encoding="utf-8")
            (root / "part.py").write_text('a = 1\nx = """\u2061\u2061', encoding="utf-8")
            rc, part = self.report(root)
            self.assertEqual(rc, 1)
            self.assertEqual((part["attempted_files"], part["scanned_files"], part["unreadable_files"]), (2, 1, 1))
            self.assertEqual([f["rule"][:5] for f in part["findings"]], ["ML000", "ML003", "ML003"])
            self.assertEqual([f["message"].split()[-1] for f in part["findings"][1:]], ["8", "9"])

    def test_directory_failure_and_explicit_hidden_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hidden = root / ".draft"
            hidden.mkdir()
            (hidden / "note.md").write_text("1 Ms", encoding="utf-8")
            self.assertEqual(self.report(root)[1]["attempted_files"], 0)
            self.assertEqual(self.report(hidden)[1]["scanned_files"], 1)
            error = PermissionError(13, "denied", str(root))
            with patch("os.scandir", side_effect=error):
                rc, report = self.report(root, root)
            self.assertEqual(rc, 1)
            self.assertEqual(report["unresolved_paths"], [str(root)])
            self.assertEqual(report["finding_count"], 1)
            self.assertEqual(report["attempted_files"], 0)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_named_pipe_counts_once_for_direct_and_directory_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pipe = root / "incoming.py"
            os.mkfifo(pipe)
            for paths in [(pipe,), (root,), (pipe, root), (root, pipe)]:
                with self.subTest(paths=paths):
                    code, report = self.report(*paths)
                    self.assertEqual(code, 1)
                    self.assertEqual(report["attempted_files"], 1)
                    self.assertEqual(report["unreadable_files"], 1)
                    self.assertEqual(report["scanned_files"], 0)
                    self.assertEqual(report["unresolved_paths"], [])
                    finding, = report["findings"]
                    self.assertEqual((finding["path"], finding["rule"], finding["message"]),
                                     (str(pipe), "ML000-UNREADABLE", "not a regular file"))

    def test_overlapping_search_paths_count_each_path_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            child = root / "a.md"
            child.write_text("5 Ms", encoding="utf-8")
            rc, report = self.report(root, child, root)
            self.assertEqual(rc, 1)
            self.assertEqual((report["scanned_files"], report["finding_count"]), (1, 1))
            # Distinct occurrences have not disappeared just because their bytes match.
            other = root / "b.md"
            other.write_text("5 Ms", encoding="utf-8")
            rc, report = self.report(root, child, other)
            self.assertEqual((report["scanned_files"], report["finding_count"]), (2, 2))
            self.assertCountEqual([(f["path"], f["column"]) for f in report["findings"]],
                                  [(str(child), 3), (str(other), 3)])

    def test_invisible_positions_survive_overlap_alias_and_relocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b, alias = (root/name for name in ("a.md", "b.md", "alias.md"))
            a.write_text("x\u2061y\u2061z", encoding="utf-8")
            originals = [a]
            for use_link in (False, True):
                if use_link:
                    try:
                        alias.symlink_to(a)
                    except (OSError, NotImplementedError):
                        # The independent copy was checked before trying a link.
                        return
                    originals.append(alias)
                for copy, col in ((a.read_bytes(), 4), ("x\u2061yz\u2061".encode(), 5)):
                    b.write_bytes(copy)
                    expected = [(str(p), 1, j) for p in originals for j in (2, 4)]
                    expected.extend([(str(b), 1, 2), (str(b), 1, col)])
                    for paths in [(root, a, root), (*originals, root, b)]:
                        code, out = self.report(*paths)
                        self.assertEqual((code, out["scanned_files"]), (1, len(originals)+1))
                        self.assertEqual(out["finding_count"], len(expected))
                        found = [(r["path"], r["line"], r["column"]) for r in out["findings"]
                                 if r["rule"] == "ML003-INVISIBLE-OP"]
                        self.assertCountEqual(found, expected)
                        # Substitute an existing location. Only its multiplicity
                        # and the missing occurrence can expose this change.
                        with self.assertRaises(AssertionError):
                            self.assertCountEqual(found[1:] + [found[-1]], expected)

    def test_collision_keeps_repeated_occurrences_and_source_lines(self):
        text = "# heading\u2028still a comment\r\n\u03d5 = \u03c6 + \u03d5\r\n"
        found = mathlint.scan_python_file(Path("example.py"), text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 2)
        self.assertIn("2:1, 2:9", found[0].message)
        self.assertIn("2:5", found[0].message)

    def test_combining_continuations_keep_the_actual_identifier(self):
        # Python's parser accepts both forms as the same full identifier,
        # even if a tokenizer splits the combining mark into its own token.
        decomposed = "e\u0301x1"
        composed = "\u00e9x1"
        source = f"{decomposed} = 1\n{composed} = 2\nprint({decomposed})\n"
        compile(source, "candidate.py", "exec")
        findings = mathlint.scan_python_file(Path("candidate.py"), source)
        self.assertEqual([f.rule for f in findings], ["ML001-PEP3131-COLLISION"])
        self.assertIn("1:1, 3:7", findings[0].message)
        self.assertIn("2:1", findings[0].message)
        # The same spelling inside a comment or string is not an identifier.
        twin = f"{decomposed} = 1\n# {composed}\ntext = '{composed}'\n"
        self.assertEqual(mathlint.scan_python_file(Path("twin.py"), twin), [])

    def test_ml001_pep3131_collision_and_clean_twin(self) -> None:
        # Bad: straight phi (U+03D5) and loopy phi (U+03C6) fold to the same NFKC identifier.
        bad = "\u03d5 = 1\n\u03c6 = 2\n"
        findings = mathlint.scan_python_file(Path("bad.py"), bad)
        rules = [f.rule for f in findings]
        self.assertIn("ML001-PEP3131-COLLISION", rules)

        # Clean twin: single consistent Unicode identifier does not collide.
        clean = "\u03c6 = 1\nprint(\u03c6)\n"
        self.assertEqual(mathlint.scan_python_file(Path("clean.py"), clean), [])

    def test_replacement_fields_retain_actual_name_occurrences(self):
        source = '\u03c6 = 1\ntext = f"é {\u03d5}"\n'
        compile(source, "fields.py", "exec")
        findings = mathlint.scan_python_file(Path("fields.py"), source)
        self.assertEqual([f.rule for f in findings], ["ML001-PEP3131-COLLISION"])
        self.assertIn("2:13", findings[0].message)
        literal = '\u03c6 = 1\ntext = f"\u03d5 {{\u03d5}}"\n'
        self.assertEqual(mathlint.scan_python_file(Path("literal.py"), literal), [])

    def test_same_spelling_in_literal_and_converted_fields(self):
        source = 'φ = 1\r\ns = f"""ϕ {{ϕ}}\r\n{ϕ!r} {φ:{ϕ}} {_mathlint_probe}"""\r\n'
        occurrences = {}
        findings = mathlint.scan_python_file(Path("places.py"), source, occurrences=occurrences)
        self.assertEqual([f.rule for f in findings], ["ML001-PEP3131-COLLISION"])
        self.assertEqual(sorted(occurrences["φ"]), [
            ("places.py", 1, 1, "φ"), ("places.py", 3, 2, "ϕ"),
            ("places.py", 3, 8, "φ"), ("places.py", 3, 11, "ϕ"),
        ])
        self.assertEqual(occurrences["_mathlint_probe"], [("places.py", 3, 16, "_mathlint_probe")])

    def test_replacement_field_identifier_roles(self):
        base, variant = "\u03c6", "\u03d5"
        for expression in (
            f"obj.{variant}",
            f"call({variant}=1)",
            f"(lambda {variant}: 0)(1)",
            f"number:>{{obj.{variant}}}",
        ):
            with self.subTest(expression=expression):
                source = f'{base} = 1\ntext = f"é {{{expression}}}"\n'
                compile(source, "fields.py", "exec")
                findings = mathlint.scan_python_file(Path("fields.py"), source)
                self.assertEqual([f.rule for f in findings], ["ML001-PEP3131-COLLISION"])
                self.assertIn(f"2:{source.splitlines()[1].index(variant)+1}", findings[-1].message)
        literal = f'{base} = 1\ntext = f"obj.{variant} call({variant}=1) lambda {variant}"\n'
        self.assertEqual(mathlint.scan_python_file(Path("literal.py"), literal), [])
        attribute = 'text = f"{obj.v\u0430lue}"\n'
        self.assertEqual([f.rule for f in mathlint.scan_python_file(Path("attr.py"), attribute)],
                         ["ML002-HOMOGRAPH-ID"])

    def test_hard_keyword_is_not_a_name_occurrence(self):
        source = "if True:\n    \uff49\uff46 = 1\n"
        compile(source, "kw.py", "exec")
        self.assertEqual(mathlint.scan_python_file(Path("kw.py"), source), [])

    def test_ml002_homograph_id_and_clean_twin(self) -> None:
        # Bad: Cyrillic 'a' (U+0430) inside an identifier.
        bad = "v\u0430lue = 42\n"
        findings = mathlint.scan_python_file(Path("bad.py"), bad)
        self.assertEqual([f.rule for f in findings], ["ML002-HOMOGRAPH-ID"])

        # Clean twin: ASCII identifier.
        clean = "value = 42\n"
        self.assertEqual(mathlint.scan_python_file(Path("clean.py"), clean), [])

    def test_greek_lookalikes_in_mixed_names(self) -> None:
        text = "é = f'{vοlt}'\nΟ = 2\nvolt = 3\nlabel = 'vοlt'\n"
        findings = mathlint.scan_python_file(Path("mixed.py"), text)
        self.assertEqual([f.rule for f in findings], ["ML002-HOMOGRAPH-ID"])
        self.assertIn("U+03BF", findings[0].message)
        self.assertIn("column 9", findings[0].message)

    def test_ml003_invisible_math_op_and_clean_twin(self) -> None:
        marks = "\u200b\u200c\u200d\u2060\ufeff"
        extra = mathlint.scan_generic_text(Path("marks.md"), marks)
        self.assertEqual([f.rule for f in extra], ["ML003-INVISIBLE-OP"] * 5)
        for col, (mark, finding) in enumerate(zip(marks, extra), 1):
            self.assertIn("U+{:04X}".format(ord(mark)), finding.message)
            self.assertIn("column {}".format(col), finding.message)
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
        # One prefix is attached and the other is separated.
        bad = "Latency 10 Ms and interval 5.0 M s.\n"
        findings = mathlint.scan_generic_text(Path("bad.tex"), bad, check_si=True)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.rule == "ML004-SI-AMBIGUITY" for f in findings))
        self.assertIn("column 12. Ms is a megasecond", findings[0].message)
        self.assertIn("column 32. M is a prefix", findings[1].message)

        # Clean twin: 'ms' (millisecond) and 'm s' (metre second, a well-formed product).
        clean = "Latency 10 ms and impulse density 5.0 m s.\n"
        self.assertEqual(mathlint.scan_generic_text(Path("clean.tex"), clean, check_si=True), [])

    def test_si_warning_retains_the_written_quantity(self):
        for quantity in ("-2.5e-3", "−2.5E−3", "+1,024.5", ".25", "0,25",
                         "−12\u202f345.5", "12\u2009345,5", "1 234 567", "10\u00a0000e3"):
            with self.subTest(quantity=quantity):
                line = f"Delay {quantity} Ms"
                finding, = mathlint.scan_generic_text(Path("units.md"), line)
                self.assertIn(repr(quantity + " Ms"), finding.message)
                self.assertIn(f"at column {line.index('Ms') + 1}.", finding.message)

        for separator, expected in [(" ", 1), ("\u202f", 0)]:
            source = f"# −12\u202f345{separator}Ms"
            hits = mathlint.scan_python_file(Path("units.py"), source, python_time_units=True)
            self.assertEqual(len(hits), expected)
            if hits:
                self.assertIn(repr(source[2:]), hits[0].message)
        text = "12 and 345 Ms"
        finding, = mathlint.scan_generic_text(Path("units.md"), text)
        self.assertIn("'345 Ms'", finding.message)

    def test_ml000_unreadable_is_reported_and_clean_twin(self) -> None:
        # An unterminated triple-quoted string stops the tokenizer: reported, not passed as clean.
        findings = mathlint.scan_python_file(Path("broken.py"), 'x = """never closed\n')
        self.assertEqual([f.rule for f in findings], ["ML000-UNREADABLE"])
        self.assertEqual(mathlint.scan_python_file(Path("fine.py"), 'x = """closed"""\n'), [])

    def test_encoding_cookie_on_second_physical_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "time.py"
            for newline in (b"\r", b"\n", b"\r\n"):
                with self.subTest(newline=newline):
                    data = newline.join((b"#!/usr/bin/python", b"# coding: latin-1",
                                         b"name = 'caf\xe9'  # 3 Ms", b""))
                    compile(data, str(source), "exec")
                    source.write_bytes(data)
                    rc, report = self.report("--python-time-units", source)
                    self.assertEqual((rc, report["scanned_files"], report["unreadable_files"]), (1, 1, 0))
                    finding, = report["findings"]
                    self.assertEqual((finding["rule"], finding["line"]), ("ML004-SI-AMBIGUITY", 3))
                    self.assertIn("column 20.", finding["message"])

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
