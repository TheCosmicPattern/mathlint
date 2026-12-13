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
    first_line_by_nfkc: Dict[str, int] = {}

    # Inspect raw source identifier tokens BEFORE Python's PEP-3131 NFKC parser folds them.
    try:
        lines = text.splitlines(keepends=True)
        idx = 0

        def readline() -> str:
            nonlocal idx
            if idx < len(lines):
                s = lines[idx]
                idx += 1
                return s
            return ""

        for tok in tokenize.generate_tokens(readline):
            if tok.type == tokenize.NAME:
                raw_name = tok.string
                nfkc_name = unicodedata.normalize("NFKC", raw_name)
                raw_by_nfkc.setdefault(nfkc_name, set()).add(raw_name)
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
                    f"the tokenizer could not read this file ({type(exc).__name__}), so it was not inspected")
        )

    for nfkc_name, raw_forms in raw_by_nfkc.items():
        if len(raw_forms) > 1:
            findings.append(
                Finding(
                    str(path),
                    first_line_by_nfkc[nfkc_name],
                    "ML001-PEP3131-COLLISION",
                    f"Distinct raw identifiers {sorted(raw_forms)} silently collapse to {nfkc_name!r} under PEP-3131 NFKC",
                )
            )
    return findings


def scan_generic_text(path: Path, text: str, check_si: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for ch, desc in INVISIBLE_MATH_OPS.items():
            if ch in line:
                findings.append(Finding(str(path), lineno, "ML003-INVISIBLE-OP", f"Hidden {desc}"))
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


def scan_paths(paths: List[Path], exts: Set[str], unreadable: List[str] | None = None) -> tuple[int, List[Finding]]:
    unreadable = [] if unreadable is None else unreadable
    scanned = 0
    all_findings: List[Finding] = []
    for root in paths:
        files = [root] if root.is_file() else [
            Path(dp) / fn
            for dp, _dns, fns in os.walk(root)
            for fn in fns
            if not any(part.startswith(".") or part == "__pycache__" for part in Path(dp).parts)
        ]
        for fp in files:
            if fp.suffix not in exts:
                continue
            text, why = read_source(fp)
            if text is None:
                # A file that could not be read was not inspected, and is reported as such: a clean
                # result must say how many files it did not look at (outside audit, 2026-12-09).
                unreadable.append(str(fp))
                all_findings.append(Finding(str(fp), 0, "ML000-UNREADABLE", f"not inspected: {why}"))
                continue
            scanned += 1
            if fp.suffix == ".py":
                all_findings.extend(scan_python_file(fp, text))
            all_findings.extend(scan_generic_text(fp, text, check_si=(fp.suffix in {".md", ".tex", ".rst"})))
    return scanned, all_findings


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="mathlint: Unicode math homograph, PEP-3131 NFKC, Trojan-Source bidi, and SI unit-case linter")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    unreadable: List[str] = []
    scanned, findings = scan_paths(args.paths, {".py", ".md", ".tex", ".rst"}, unreadable)
    if args.json:
        print(json.dumps({"scanned_files": scanned, "unreadable_files": len(unreadable), "attempted_files": scanned + len(unreadable),
                          "finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.message}")
        print(f"Scanned {scanned} file{'' if scanned == 1 else 's'} ({len(unreadable)} not readable, "
              f"{scanned + len(unreadable)} attempted); {len(findings)} findings.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
