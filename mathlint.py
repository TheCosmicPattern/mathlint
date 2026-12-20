#!/usr/bin/env python3
"""mathlint — Zero-Dependency Unicode Math Homograph, PEP-3131 NFKC Collision,
MathML Invisible-Operator, Trojan-Source Bidi & SI Unit-Case Linter.

What this catches that standard linters miss:
  1. ML001-PEP3131-COLLISION:
     Detects when two distinct raw source identifiers (e.g. straight phi U+03D5 vs loopy
     phi U+03C6, or styled math bold P vs Latin P) silently collapse to the SAME Python
     variable name after PEP-3131 NFKC normalization.
  2. ML002-HOMOGRAPH-ID:
     Flags cross-script Cyrillic lookalikes (e.g. Cyrillic 'a'/'e'/'o'/'P'/'C')
     inside Python identifier names (supply-chain Trojan-Source defense).
  3. ML003-INVISIBLE-OP:
     Flags invisible MathML operators (U+2061..U+2064) and every bidirectional
     embedding, override and isolate control used by Trojan Source
     (CVE-2021-42574: U+202A..U+202E, U+2066..U+2069) in code or documentation.
  4. ML004-SI-AMBIGUITY:
     Flags `Ms` and `M s` after a number in prose. `Ms` is the SI symbol for the
     megasecond (prefix M, unit s; SI Brochure, 9th ed.; ISO 80000-1), so it is
     well defined, but a megasecond is rare and `Ms` is far more often a case
     slip for `ms` (millisecond), whose value is 10^9 times smaller. `M s` is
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
import io
import json
import os
import re
import sys
import tokenize
import unicodedata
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

INVISIBLE_MATH_OPS: Dict[str, str] = {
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

SI_AMBIG_RE = re.compile(r"\b\d+(?:\.\d+)?\s+(Ms|M\s+s)\b")


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    message: str


def scan_python_file(path: Path, text: str) -> List[Finding]:
    findings: List[Finding] = []
    raw_by_nfkc: Dict[str, Set[str]] = {}
    positions: Dict[str, List[str]] = {}
    first_line_by_nfkc: Dict[str, int] = {}

    # Inspect raw source identifiers BEFORE Python's PEP-3131 NFKC parser folds them.
    # A tokenizer can expose a valid combining continuation as a separate token.
    # Use the actual contiguous physical source, not normalization or token concatenation across gaps.
    consumed_until = (0, 0)
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text, newline=None).readline):
            if tok.type == tokenize.NAME and tok.start >= consumed_until:
                end = tok.end[1]
                while end < len(tok.line) and ("a" + tok.line[end]).isidentifier():
                    end += 1
                raw_name = tok.line[tok.start[1]:end]
                consumed_until = (tok.start[0], end)
                nfkc_name = unicodedata.normalize("NFKC", raw_name)
                raw_by_nfkc.setdefault(nfkc_name, set()).add(raw_name)
                positions.setdefault(raw_name, []).append(f"{tok.start[0]}:{tok.start[1]+1}")
                first_line_by_nfkc.setdefault(nfkc_name, tok.start[0])
                for ch in raw_name:
                    if ch in CONFUSABLE_CHARS:
                        findings.append(
                            Finding(
                                str(path),
                                tok.start[0],
                                "ML002-HOMOGRAPH-ID",
                                f"Identifier {raw_name!r} contains {CONFUSABLE_CHARS[ch]}",
                            )
                        )
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        findings.append(
            Finding(str(path), getattr(exc, "lineno", None) or 0, "ML000-UNREADABLE",
                    f"tokenization incomplete ({type(exc).__name__}). Earlier findings and text checks are retained")
        )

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


def scan_generic_text(path: Path, text: str, check_si: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(io.StringIO(text, newline=None), 1):
        for column, ch in enumerate(line, 1):
            if ch in INVISIBLE_MATH_OPS:
                findings.append(Finding(str(path), lineno, "ML003-INVISIBLE-OP",
                                        f"Hidden {INVISIBLE_MATH_OPS[ch]} at column {column}"))
        if check_si:
            for m in SI_AMBIG_RE.finditer(line):
                findings.append(
                    Finding(
                        str(path),
                        lineno,
                        "ML004-SI-AMBIGUITY",
                        (f"Unit token {m.group(0)!r}: 'Ms' is the megasecond (10^6 s), most often a case slip for 'ms' "
                         f"(10^-3 s); 'M s' is no SI symbol. Confirm the unit meant"),
                    )
                )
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
               directory_errors: List[str] | None = None) -> tuple[int, List[Finding]]:
    unreadable = [] if unreadable is None else unreadable
    directory_errors = [] if directory_errors is None else directory_errors
    scanned = 0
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
                token_findings = scan_python_file(fp, text)
                all_findings.extend(token_findings)
            if any(f.rule == "ML000-UNREADABLE" for f in token_findings):
                unreadable.append(str(fp))
            else:
                scanned += 1
            all_findings.extend(scan_generic_text(fp, text, check_si=(fp.suffix in {".md", ".tex", ".rst"})))
    return scanned, all_findings


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="mathlint: Unicode math homograph, PEP-3131 NFKC, Trojan-Source bidi, and SI unit-case linter")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    unreadable: List[str] = []
    directory_errors: List[str] = []
    scanned, findings = scan_paths(args.paths, {".py", ".md", ".tex", ".rst"}, unreadable, directory_errors)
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
