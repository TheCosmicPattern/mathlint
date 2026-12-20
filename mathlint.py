#!/usr/bin/env python3
"""mathlint — Zero-Dependency Unicode Math Homograph, PEP-3131 NFKC Collision,
MathML Invisible-Operator, Trojan-Source Bidi & SI Unit-Case Linter.

What this catches that standard linters miss:
  1. ML001-PEP3131-COLLISION:
     Detects when two distinct raw source identifiers (e.g. straight phi U+03D5 vs loopy
     phi U+03C6, or styled math bold P vs Latin P) normalize to the same Python identifier spelling under PEP-3131.
     Shared spelling does not establish shared binding.
  2. ML002-HOMOGRAPH-ID:
     Flags listed Cyrillic lookalikes (e.g. Cyrillic 'a'/'e'/'o'/'P'/'C')
     inside Python identifiers, and selected Greek lookalikes in names containing Latin letters.
  3. ML003-INVISIBLE-OP:
     Flags selected zero-width marks, invisible MathML operators (U+2061..U+2064) and every bidirectional
     embedding, override and isolate control used by Trojan Source
     (CVE-2021-42574: U+202A..U+202E, U+2066..U+2069) in code or documentation.
  4. ML004-SI-AMBIGUITY:
     Flags `Ms` and `M s` after a number in prose. `Ms` is the SI symbol for the
     megasecond (prefix M, unit s; SI Brochure, 9th ed.; ISO 80000-1), so it is
     well defined, and its value is 10^9 times that of `ms` (millisecond). `M s` is
     not an SI symbol at all: `M` alone is a prefix without a unit. Both are
     flagged for a reader to confirm; neither is rewritten.
  0. ML000-UNREADABLE:
     Any `.py`, `.md`, `.tex`, or `.rst` file that cannot be read or decoded
     (a Python file in the encoding its PEP 263 declaration names, UTF-8
     otherwise), or a Python file the tokenizer cannot read, is reported rather
     than passed in silence: a file not inspected is not a file found clean.

License: Apache-2.0 (Python 3.9+ stdlib only, exit code 0 = clean, 1 = findings).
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
    r"(?<!\w)[+−-]?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:[.,]\d+)?|\.\d+)"
    r"(?:[eE][+−-]?\d+)?"
    r"\s+(Ms|M\s+s|[mM](?:Hz|S|W))\b"
)


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    message: str


def unit_findings(path, line, text, extended, offset=0):
    for match in SI_AMBIG_RE.finditer(text):
        if match[1] == "Ms":
            meaning = "Ms is a megasecond, a billion milliseconds"
        elif match[1].endswith("s"):
            meaning = "M is a prefix and must be attached to its unit"
        elif extended:
            meaning = "m and M mean milli and mega. Either can be intended"
        else:
            continue
        yield Finding(str(path), line, "ML004-SI-AMBIGUITY",
                      f"Confirm {match[0]!r} at column {offset + match.start(1) + 1}. {meaning}.")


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


# On some older CPython builds the byte span for a converted field starts in
# the literal, even when an identically spelled name happens to be there.
_LOCATION_EXAMPLE = "f'abc {sample!r}'"
_SAMPLE_NAME = next(n for n in ast.walk(ast.parse(_LOCATION_EXAMPLE)) if isinstance(n, ast.Name))
_NEEDS_FIELD_PROBE = ast.get_source_segment(_LOCATION_EXAMPLE, _SAMPLE_NAME) != "sample"


def scan_python_file(path: Path, text: str, *, occurrences=None, unit_case=False) -> List[Finding]:
    findings: List[Finding] = []
    raw_by_nfkc: Dict[str, Set[str]] = {}
    positions: Dict[str, List[str]] = {}
    first_line_by_nfkc: Dict[str, int] = {}

    # Source positions distinguish identifier occurrences, not merely their normalized spelling.
    seen = set()

    def record(raw_name, line, column):
        if keyword.iskeyword(raw_name) or (line, column) in seen:
            return
        seen.add((line, column))
        nfkc_name = unicodedata.normalize("NFKC", raw_name)
        if occurrences is not None:
            occurrences.setdefault(nfkc_name, []).append((str(path), line, column + 1, raw_name))
        raw_by_nfkc.setdefault(nfkc_name, set()).add(raw_name)
        positions.setdefault(raw_name, []).append(f"{line}:{column+1}")
        first_line_by_nfkc[nfkc_name] = min(line, first_line_by_nfkc.get(nfkc_name, line))
        has_latin = any(
            unicodedata.name(ch, "").startswith("LATIN ") for ch in raw_name
        )
        for index, ch in enumerate(raw_name):
            if has_latin and ch in GREEK_LOOKALIKES:
                findings.append(Finding(str(path), line, "ML002-HOMOGRAPH-ID",
                                        "Mixed identifier {!r} contains U+{:04X} {} at column {}".format(
                                            raw_name, ord(ch), unicodedata.name(ch), column + index + 1)))
            if ch in CONFUSABLE_CHARS:
                findings.append(Finding(str(path), line, "ML002-HOMOGRAPH-ID",
                                        f"Identifier {raw_name!r} contains {CONFUSABLE_CHARS[ch]}"))

    # Inspect before PEP-3131 normalization. A combining continuation can be a
    # separate token; extend only along contiguous physical source characters.
    consumed_until = (0, 0)
    opaque_fstrings = []
    incomplete = False
    prose_tokens = {tokenize.STRING, tokenize.COMMENT, getattr(tokenize, "FSTRING_MIDDLE", -1)}
    source_lines = list(io.StringIO(text, newline=None)) if unit_case else []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text, newline=None).readline):
            if unit_case and tok.type in prose_tokens:
                # Doubled braces can occupy different widths in an f-string
                # token and the original text. Quote the physical source.
                for line in range(tok.start[0], tok.end[0] + 1):
                    start = tok.start[1] if line == tok.start[0] else 0
                    end = tok.end[1] if line == tok.end[0] else None
                    findings.extend(unit_findings(path, line, source_lines[line - 1][start:end], True, start))
            if tok.type == tokenize.STRING and re.match(r"(?i)^(?:fr|rf|f)['\"]", tok.string):
                opaque_fstrings.append(tok)
            if tok.type == tokenize.NAME and tok.start >= consumed_until:
                end = tok.end[1]
                while end < len(tok.line) and ("a" + tok.line[end]).isidentifier():
                    end += 1
                raw_name = tok.line[tok.start[1]:end]
                consumed_until = (tok.start[0], end)
                record(raw_name, *tok.start)
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        incomplete = True
        findings.append(
            Finding(str(path), getattr(exc, "lineno", None) or 0, "ML000-UNREADABLE",
                    f"tokenization incomplete ({type(exc).__name__}). Earlier findings and text checks are retained")
        )

    # Python versions whose tokenizer returns one opaque STRING for an f-string
    # do not expose its replacement-field NAME tokens. Recover source
    # identifiers using parser UTF-8 byte offsets, including names stored as
    # string fields of AST nodes rather than separate Name expressions.
    # If a location cannot be verified against the original spelling, report it
    # as incomplete instead of fabricating a raw identifier.
    if opaque_fstrings and not incomplete:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError) as exc:
            findings.append(Finding(str(path), getattr(exc, "lineno", None) or 0,
                                    "ML000-UNREADABLE", "replacement-field parsing incomplete"))
        else:
            if _NEEDS_FIELD_PROBE:
                for token in opaque_fstrings:
                    try:
                        complete = _legacy_field_locations(token, record)
                    except (SyntaxError, ValueError, RecursionError):
                        complete = False
                    if not complete:
                        findings.append(Finding(str(path), token.start[0], "ML000-UNREADABLE",
                                                "replacement-field identifier location could not be verified"))
            lines = list(io.StringIO(text, newline=None))
            for field in (() if _NEEDS_FIELD_PROBE else ast.walk(tree)):
                if not isinstance(field, ast.FormattedValue):
                    continue
                for node in ast.walk(field.value):
                    if isinstance(node, ast.Name):
                        expected, edge = node.id, "span"
                    elif isinstance(node, ast.Attribute):
                        expected, edge = node.attr, "end"
                    elif isinstance(node, ast.keyword) and node.arg is not None:
                        expected, edge = node.arg, "start"
                    elif isinstance(node, ast.arg):
                        expected, edge = node.arg, "start"
                    else:
                        continue
                    line = node.end_lineno if edge == "end" else node.lineno
                    physical_line = lines[line-1]
                    raw_line = physical_line.encode("utf-8")
                    try:
                        if edge == "end":
                            end = len(raw_line[:node.end_col_offset].decode("utf-8"))
                            col = end
                            while col > 0 and ("a" + physical_line[col-1]).isidentifier():
                                col -= 1
                        else:
                            col = len(raw_line[:node.col_offset].decode("utf-8"))
                            if edge == "span":
                                end = len(raw_line[:node.end_col_offset].decode("utf-8"))
                            else:
                                end = col
                                while end < len(physical_line) and ("a" + physical_line[end]).isidentifier():
                                    end += 1
                        raw_name = physical_line[col:end]
                    except UnicodeDecodeError:
                        raw_name, col = "", 0
                    if ((edge == "span" and node.end_lineno != line)
                            or not raw_name.isidentifier()
                            or unicodedata.normalize("NFKC", raw_name) != expected):
                        findings.append(Finding(str(path), line, "ML000-UNREADABLE",
                                                "replacement-field identifier location could not be verified"))
                        continue
                    record(raw_name, line, col)

    for nfkc_name, raw_forms in raw_by_nfkc.items():
        if len(raw_forms) > 1:
            findings.append(
                Finding(
                    str(path),
                    first_line_by_nfkc[nfkc_name],
                    "ML001-PEP3131-COLLISION",
                    f"Distinct identifiers normalize to {nfkc_name!r} under PEP-3131 NFKC. "
                    + " | ".join(f"{name!r} at {', '.join(positions[name])}" for name in sorted(raw_forms)),
                )
            )
    return findings


def scan_generic_text(path: Path, text: str, check_si: bool = True, *, unit_case=False) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(io.StringIO(text, newline=None), 1):
        for column, ch in enumerate(line, 1):
            if ch in INVISIBLE_MATH_OPS:
                findings.append(Finding(str(path), lineno, "ML003-INVISIBLE-OP",
                                        f"Hidden {INVISIBLE_MATH_OPS[ch]} at column {column}"))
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
            encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        except SyntaxError as exc:
            return None, f"invalid coding declaration ({exc})"
    try:
        return data.decode(encoding), ""
    except (UnicodeDecodeError, LookupError) as exc:
        return None, f"cannot be decoded as {encoding} ({type(exc).__name__})"


def scan_paths(paths: List[Path], exts: Set[str], unreadable: List[str] | None = None,
               directory_errors: List[str] | None = None, *, cross_file=False, unit_case=False) -> tuple[int, List[Finding]]:
    unreadable = [] if unreadable is None else unreadable
    directory_errors = [] if directory_errors is None else directory_errors
    scanned = 0
    occurrences = {} if cross_file else None
    # A repeated traversal of the same path is not a second source occurrence.
    # Distinct paths (including symlink spellings and equal-byte files) remain distinct.
    seen_paths: Set[Path] = set()
    all_findings: List[Finding] = []

    def walk_error(exc: OSError) -> None:
        directory = str(exc.filename or root)
        directory_errors.append(directory)
        all_findings.append(Finding(directory, 0, "ML000-UNREADABLE",
                                    f"cannot enumerate directory ({type(exc).__name__}). File count unknown"))

    for root in paths:
        if root.is_dir():
            files = []
            for dp, dirs, names in os.walk(root, onerror=walk_error):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                files.extend(Path(dp) / name for name in sorted(names))
        elif root.is_file() or (not root.exists() and root.suffix in exts):
            files = [root]
        else:
            directory_errors.append(str(root))
            all_findings.append(Finding(str(root), 0, "ML000-UNREADABLE",
                                        "input path unavailable. File count unknown"))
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
                # A file that could not be read was not inspected, and is reported as such: a clean
                # result must say how many files it did not look at (outside audit, 2026-12-09).
                unreadable.append(str(fp))
                all_findings.append(Finding(str(fp), 0, "ML000-UNREADABLE", f"not inspected: {why}"))
                continue
            token_findings = []
            if fp.suffix == ".py":
                token_findings = scan_python_file(fp, text, occurrences=occurrences, unit_case=unit_case)
                all_findings.extend(token_findings)
            if any(f.rule == "ML000-UNREADABLE" for f in token_findings):
                unreadable.append(str(fp))
            else:
                scanned += 1
            all_findings.extend(scan_generic_text(fp, text, check_si=(fp.suffix in {".md", ".tex", ".rst"}),
                                                  unit_case=unit_case))
    for name, records in sorted((occurrences or {}).items()):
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
    ap.add_argument("--unit-case", action="store_true", help="review milli/mega units in prose, including Python comments and strings")
    args = ap.parse_args(argv)
    unreadable: List[str] = []
    directory_errors: List[str] = []
    scanned, findings = scan_paths(args.paths, {".py", ".md", ".tex", ".rst"}, unreadable, directory_errors,
                                   cross_file=args.cross_file, unit_case=args.unit_case)
    if args.json:
        print(json.dumps({"scanned_files": scanned, "unreadable_files": len(unreadable), "attempted_files": scanned + len(unreadable),
                          "unresolved_paths": directory_errors,
                          "finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.message}")
        print(f"Scanned {scanned} file{'' if scanned == 1 else 's'} ({len(unreadable)} incomplete, "
              f"{scanned + len(unreadable)} attempted), {len(directory_errors)} unresolved paths, "
              f"{len(findings)} findings.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
