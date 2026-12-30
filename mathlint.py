#!/usr/bin/env python3
"""Locate identifier collisions, lookalikes, invisible operators and unit slips.

Report the characters actually present. One normalized name can have
several spellings and separate bindings. The command returns 1 for any
finding, including incomplete inspection, and 0 for no findings among
the selected inputs. See README.md for the scope of each rule.

Python 3.9+ standard library. Apache-2.0.
"""
from __future__ import annotations

import argparse
import ast
import keyword
import io
import json
import os
import re
import sys
import tokenize
import unicodedata
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Set

CONFUSABLE_CHARS: Dict[str, str] = {
    "\u0410": "Cyrillic A (looks like Latin A)",
    "\u0412": "Cyrillic Ve (looks like Latin B)",
    "\u0415": "Cyrillic Ie (looks like Latin E)",
    "\u041A": "Cyrillic Ka (looks like Latin K)",
    "\u041C": "Cyrillic Em (looks like Latin M)",
    "\u041D": "Cyrillic En (looks like Latin H)",
    "\u041E": "Cyrillic O (looks like Latin O)",
    "\u041F": "Cyrillic Pe (looks like Greek Pi)",
    "\u0420": "Cyrillic Er (looks like Latin P)",
    "\u0421": "Cyrillic Es (looks like Latin C)",
    "\u0422": "Cyrillic Te (looks like Latin T)",
    "\u0425": "Cyrillic Ha (looks like Latin X)",
    "\u0430": "Cyrillic a (looks like Latin a)",
    "\u0435": "Cyrillic ie (looks like Latin e)",
    "\u043E": "Cyrillic o (looks like Latin o)",
    "\u0440": "Cyrillic er (looks like Latin p)",
    "\u0441": "Cyrillic es (looks like Latin c)",
    "\u0443": "Cyrillic u (looks like Latin y)",
    "\u0445": "Cyrillic ha (looks like Latin x)",
}

GREEK_LOOKALIKES = frozenset("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧο")

INVISIBLE_MATH_OPS: Dict[str, str] = {
    "\u200B": "U+200B ZERO WIDTH SPACE",
    "\u200C": "U+200C ZERO WIDTH NON-JOINER",
    "\u200D": "U+200D ZERO WIDTH JOINER",
    "\u2060": "U+2060 WORD JOINER",
    "\uFEFF": "U+FEFF ZERO WIDTH NO-BREAK SPACE",
    "\u2061": "U+2061 FUNCTION APPLICATION",
    "\u2062": "U+2062 INVISIBLE TIMES",
    "\u2063": "U+2063 INVISIBLE SEPARATOR",
    "\u2064": "U+2064 INVISIBLE PLUS",
    # The bidirectional controls of CVE-2021-42574 (Trojan Source), all nine.
    "\u202A": "U+202A LEFT-TO-RIGHT EMBEDDING (Trojan Source)",
    "\u202B": "U+202B RIGHT-TO-LEFT EMBEDDING (Trojan Source)",
    "\u202C": "U+202C POP DIRECTIONAL FORMATTING (Trojan Source)",
    "\u202D": "U+202D LEFT-TO-RIGHT OVERRIDE (Trojan Source)",
    "\u202E": "U+202E RIGHT-TO-LEFT OVERRIDE (Trojan Source)",
    "\u2066": "U+2066 LEFT-TO-RIGHT ISOLATE (Trojan Source)",
    "\u2067": "U+2067 RIGHT-TO-LEFT ISOLATE (Trojan Source)",
    "\u2068": "U+2068 FIRST STRONG ISOLATE (Trojan Source)",
    "\u2069": "U+2069 POP DIRECTIONAL ISOLATE (Trojan Source)",
}

SI_AMBIG_RE = re.compile(
    r"(?<!\w)[+−-]?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|"
    r"\d{1,3}(?:[ \u00a0\u2009\u202f]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?|\.\d+)"
    r"(?:[eE][+−-]?\d+)?"
    r"(?P<separator>\s+)(?P<unit>Ms|M\s+s|[mM](?:Hz|S|W))\b"
)


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    message: str
    column: int | None = None

    @classmethod
    def at(cls, path, line, column, rule, message, suffix=""):
        """Keep one physical position for the printed and structured forms."""
        return cls(str(path), line, rule, f"{message} at column {column}{suffix}", column)


def unit_findings(path, line, text, extended, offset=0, *, spaces_and_tabs=False):
    for match in SI_AMBIG_RE.finditer(text):
        unit = match["unit"]
        if spaces_and_tabs and any(c.isspace() and c not in " \t" for c in match["separator"] + unit):
            continue
        if unit == "Ms":
            meaning = "Ms is a megasecond, a billion milliseconds"
        elif unit.endswith("s"):
            meaning = "M is a prefix and must be attached to its unit"
        elif extended:
            meaning = "m and M mean milli and mega. Either can be intended"
        else:
            continue
        yield Finding.at(path, line, offset + match.start("unit") + 1, "ML004-SI-AMBIGUITY",
                         f"Confirm {match[0]!r}", f". {meaning}.")


def _expression_names(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.keyword) and node.arg is not None:
            yield node.arg
        elif isinstance(node, ast.arg):
            yield node.arg


def _legacy_field_locations(token, record):
    """Check a physical spelling by changing it in a parse-only copy of this token."""
    source = token.string
    names = Counter(_expression_names(ast.parse(source, mode="eval")))
    if not names:
        return True
    marker = "_mathlint_probe"
    while marker in names:
        marker += "_"
    found = Counter()
    offset = 0
    for row, line in enumerate(io.StringIO(source, newline=None)):
        col = 0
        while col < len(line):
            if not line[col].isidentifier():
                col += 1
                continue
            end = col + 1
            while end < len(line) and ("a" + line[end]).isidentifier():
                end += 1
            spelling = line[col:end]
            name = unicodedata.normalize("NFKC", spelling)
            if found[name] < names[name]:
                trial = source[:offset + col] + marker + source[offset + end:]
                try:
                    trial_names = Counter(_expression_names(ast.parse(trial, mode="eval")))
                except (SyntaxError, ValueError, RecursionError):
                    trial_names = Counter()
                if trial_names[marker] == 1:
                    del trial_names[marker]
                    trial_names[name] += 1
                    if trial_names == names:
                        record(spelling, token.start[0] + row, col + (0 if row else token.start[1]))
                        found[name] += 1
                        if found == names:
                            return True
            col = end
        offset += len(line)
    return False


def scan_python_file(path: Path, text: str, *, occurrences=None, unit_case=False,
                     python_time_units=False) -> List[Finding]:
    findings: List[Finding] = []
    local = {}

    # Source positions distinguish identifier occurrences, not merely their normalized spelling.
    seen = set()

    def record(raw_name, line, column):
        if keyword.iskeyword(raw_name) or (line, column) in seen:
            return
        seen.add((line, column))
        name = unicodedata.normalize("NFKC", raw_name)
        local.setdefault(name, []).append((str(path), line, column + 1, raw_name))
        has_latin = any(
            unicodedata.name(ch, "").startswith("LATIN ") for ch in raw_name
        )
        for index, ch in enumerate(raw_name):
            if has_latin and ch in GREEK_LOOKALIKES:
                findings.append(Finding.at(path, line, column + index + 1, "ML002-HOMOGRAPH-ID",
                                           f"Mixed identifier {raw_name!r} contains U+{ord(ch):04X} {unicodedata.name(ch)}"))
            if ch in CONFUSABLE_CHARS:
                findings.append(Finding.at(path, line, column + index + 1, "ML002-HOMOGRAPH-ID",
                                           f"Identifier {raw_name!r} contains {CONFUSABLE_CHARS[ch]}"))

    # Inspect before PEP-3131 normalization. A combining continuation can be a
    # separate token; extend only along contiguous physical source characters.
    consumed_until = (0, 0)
    legacy_fields = False
    prose_tokens = {tokenize.STRING, tokenize.COMMENT, getattr(tokenize, "FSTRING_MIDDLE", -1)}
    review_prose = unit_case or python_time_units
    source_lines = list(io.StringIO(text, newline=None)) if review_prose else []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text, newline=None).readline):
            if review_prose and tok.type in prose_tokens:
                # Doubled braces can occupy different widths in an f-string
                # token and the original text. Quote the physical source.
                for line in range(tok.start[0], tok.end[0] + 1):
                    start = tok.start[1] if line == tok.start[0] else 0
                    end = tok.end[1] if line == tok.end[0] else None
                    findings.extend(unit_findings(path, line, source_lines[line - 1][start:end],
                                                  unit_case, start, spaces_and_tabs=not unit_case))
            if tok.type == tokenize.STRING and re.match(r"(?i)^(?:fr|rf|f)['\"]", tok.string):
                legacy_fields = True
                # An older tokenizer can emit a whole f-string before a later
                # error. Check this token now. A broken suffix must not erase
                # a verified name or turn the literal beside it into a use.
                try:
                    complete = _legacy_field_locations(tok, record)
                except (SyntaxError, ValueError, RecursionError):
                    complete = False
                if not complete:
                    findings.append(Finding(str(path), tok.start[0], "ML000-UNREADABLE",
                                            "replacement-field identifier location could not be verified"))
            if tok.type == tokenize.NAME and tok.start >= consumed_until:
                end = tok.end[1]
                while end < len(tok.line) and ("a" + tok.line[end]).isidentifier():
                    end += 1
                raw_name = tok.line[tok.start[1]:end]
                consumed_until = (tok.start[0], end)
                record(raw_name, *tok.start)
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        findings.append(
            Finding(str(path), getattr(exc, "lineno", None) or 0, "ML000-UNREADABLE",
                    f"tokenization incomplete ({type(exc).__name__}). Earlier findings and text checks are retained")
        )

    else:
        if legacy_fields:
            try:
                ast.parse(text)
            except (SyntaxError, ValueError, RecursionError) as exc:
                findings.append(Finding(str(path), getattr(exc, "lineno", None) or 0,
                                        "ML000-UNREADABLE", "module parsing incomplete"))

    # Use the very same physical occurrences for local diagnostics,
    # cross-file comparison and lookup, even when there is no collision.
    for name, records in local.items():
        if occurrences is not None:
            occurrences.setdefault(name, []).extend(records)
        forms = {}
        for _, line, column, raw in records:
            forms.setdefault(raw, []).append(f"{line}:{column}")
        if len(forms) > 1:
            findings.append(Finding(
                str(path), records[0][1], "ML001-PEP3131-COLLISION",
                f"Distinct spellings normalize to {name!r} under PEP-3131 NFKC. "
                + " | ".join(f"{raw!r} at {', '.join(forms[raw])}" for raw in sorted(forms)),
            ))
    return findings


def scan_generic_text(path: Path, text: str, check_si: bool = True, *, unit_case=False) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(io.StringIO(text, newline=None), 1):
        for column, ch in enumerate(line, 1):
            if ch in INVISIBLE_MATH_OPS:
                findings.append(Finding.at(path, lineno, column, "ML003-INVISIBLE-OP",
                                           f"Hidden {INVISIBLE_MATH_OPS[ch]}"))
        if check_si:
            findings.extend(unit_findings(path, lineno, line, unit_case))
    return findings


def read_source(fp: Path) -> tuple[str | None, str]:
    """The text of a file as its own language declares it: a Python file in the encoding of its
    PEP 263 coding declaration (UTF-8 when it has none), any other file as UTF-8. Returns
    (None, reason) when the bytes cannot be read or decoded that way."""
    try:
        data = fp.read_bytes()
    except OSError as exc:
        return None, f"unreadable ({type(exc).__name__})"
    encoding = "utf-8-sig"
    if fp.suffix == ".py":
        try:
            # The encoding cookie can be on either of the first two physical
            # lines. BytesIO.readline alone treats a CR-only file as one line.
            lines = (m[0] for m in re.finditer(rb"[^\r\n]*(?:\r\n?|\n|$)", data))
            encoding, _ = tokenize.detect_encoding(lambda: next(lines, b""))
        except SyntaxError as exc:
            return None, f"invalid coding declaration ({exc})"
    try:
        return data.decode(encoding), ""
    except (UnicodeDecodeError, LookupError) as exc:
        return None, f"cannot be decoded as {encoding} ({type(exc).__name__})"


def scan_paths(paths: List[Path], exts: Set[str], unreadable: List[str] | None = None,
               directory_errors: List[str] | None = None, *, cross_file=False, unit_case=False,
               python_time_units=False, occurrences=None) -> tuple[int, List[Finding]]:
    unreadable = [] if unreadable is None else unreadable
    directory_errors = [] if directory_errors is None else directory_errors
    scanned = 0
    if cross_file and occurrences is None:
        occurrences = {}
    # A repeated traversal of the same path is not a second source occurrence.
    # Distinct paths (including symlink spellings and equal-byte files) remain distinct.
    seen_paths: Set[Path] = set()
    unresolved: Set[Path] = set()
    all_findings: List[Finding] = []

    def record_unresolved(path: Path, reason: str) -> None:
        key = path.absolute()
        if key not in unresolved:
            unresolved.add(key)
            directory_errors.append(str(path))
            all_findings.append(Finding(str(path), 0, "ML000-UNREADABLE", reason + ". File count unknown"))

    def walk_error(exc: OSError) -> None:
        record_unresolved(Path(exc.filename or root), f"cannot enumerate directory ({type(exc).__name__})")

    for root in paths:
        if root.is_dir():
            files = []
            for dp, dirs, names in os.walk(root, onerror=walk_error):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                files.extend(Path(dp) / name for name in sorted(names))
        elif root.suffix in exts or root.is_file():
            files = [root]
        else:
            record_unresolved(root, "input path unavailable")
            continue
        for fp in files:
            if fp.suffix not in exts:
                continue
            key = fp.absolute()
            if key in seen_paths:
                continue
            seen_paths.add(key)
            if fp.exists() and not fp.is_file():
                unreadable.append(str(fp))
                all_findings.append(Finding(str(fp), 0, "ML000-UNREADABLE", "not a regular file"))
                continue
            text, why = read_source(fp)
            if text is None:
                # An incomplete input cannot count as a negative observation.
                unreadable.append(str(fp))
                all_findings.append(Finding(str(fp), 0, "ML000-UNREADABLE", f"not inspected: {why}"))
                continue
            token_findings = []
            if fp.suffix == ".py":
                token_findings = scan_python_file(fp, text, occurrences=occurrences, unit_case=unit_case,
                                                  python_time_units=python_time_units)
                all_findings.extend(token_findings)
            if any(f.rule == "ML000-UNREADABLE" for f in token_findings):
                unreadable.append(str(fp))
            else:
                scanned += 1
            all_findings.extend(scan_generic_text(fp, text, check_si=(fp.suffix in {".md", ".tex", ".rst"}),
                                                  unit_case=unit_case))
    if not cross_file:
        return scanned, all_findings
    for name, records in sorted(occurrences.items()):
        if len({path for path, _, _, _ in records}) < 2 or len({raw for _, _, _, raw in records}) < 2:
            continue
        records.sort()
        first_path, first_line, _, _ = records[0]
        locations = ", ".join(f"{raw!r} at {path}:{line}:{column}" for path, line, column, raw in records)
        all_findings.append(Finding(first_path, first_line, "ML001-PEP3131-COLLISION",
                                    f"Distinct spellings normalize to {name!r} across files. Check scope. {locations}"))
    return scanned, all_findings


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="mathlint: Unicode math homograph, PEP-3131 NFKC, Trojan-Source bidi, and SI unit-case linter")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--cross-file", action="store_true", help="also report spellings in different files that normalize to the same identifier")
    ap.add_argument("--name", help="locate Python identifier spellings with this NFKC form, including singletons")
    ap.add_argument("--unit-case", action="store_true", help="review milli/mega units in prose, including Python comments and strings")
    ap.add_argument("--python-time-units", action="store_true",
                    help="review Ms and M s in Python comments and strings using spaces or tabs")
    args = ap.parse_args(argv)
    if args.name is not None and not args.name.isidentifier():
        ap.error("--name expects one Python identifier spelling")
    occurrences = {} if args.name is not None else None
    unreadable: List[str] = []
    directory_errors: List[str] = []
    scanned, findings = scan_paths(args.paths, {".py", ".md", ".tex", ".rst"}, unreadable, directory_errors,
                                   cross_file=args.cross_file, unit_case=args.unit_case,
                                   python_time_units=args.python_time_units, occurrences=occurrences)
    lookup = {}
    if args.name is not None:
        name = unicodedata.normalize("NFKC", args.name)
        lookup = {"normalized": name, "occurrences": [
            dict(path=p, line=i, column=j, spelling=s) for p, i, j, s in sorted(occurrences.get(name, ()))
        ]}
    if args.json:
        print(json.dumps({"scanned_files": scanned, "unreadable_files": len(unreadable),
                          "attempted_files": scanned + len(unreadable), "unresolved_paths": directory_errors,
                          "finding_count": len(findings), "findings": [asdict(f) for f in findings],
                          **lookup}, indent=2))
    else:
        if lookup:
            print(f"Python name {lookup['normalized']!r} · {len(lookup['occurrences'])} occurrences")
            for item in lookup["occurrences"]:
                print("{path}:{line}:{column}: {spelling!r}".format(**item))
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.message}")
        print(f"Scanned {scanned} file{'' if scanned == 1 else 's'} ({len(unreadable)} incomplete, "
              f"{scanned + len(unreadable)} attempted), {len(directory_errors)} unresolved paths, "
              f"{len(findings)} findings.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
