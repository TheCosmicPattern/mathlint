#!/usr/bin/env python3
"""mathlint — Zero-Dependency Unicode Math Homograph, PEP-3131 NFKC Collision,
MathML Invisible-Operator & ISO 80000-2 SI Case-Space Linter.

What this catches that standard linters miss:
  1. ML001-PEP3131-COLLISION:
     Detects when two distinct raw source identifiers (e.g. straight phi U+03D5 vs loopy
     phi U+03C6, or styled math bold P vs Latin P) silently collapse to the SAME Python
     variable name after PEP-3131 NFKC normalization.
  2. ML002-HOMOGRAPH-ID:
     Flags cross-script Cyrillic lookalikes (e.g. Cyrillic 'a'/'e'/'o'/'P'/'C')
     inside Python identifier names (supply-chain Trojan-Source defense).
  3. ML003-INVISIBLE-OP:
     Flags invisible MathML operators (U+2061..U+2064) and bidi override/isolate
     controls (U+202D, U+202E, U+2066, U+2067, U+2069) in code or documentation.
  4. ML004-SI-AMBIGUITY:
     Flags ambiguous ISO 80000-2 SI unit tokens such as `Ms` (megaseconds vs
     meter-seconds `m s`) or unspaced `M s` next to numeric quantities in prose.

License: Apache-2.0 (Python 3.9+ stdlib only, exit code 0 = clean, 1 = findings).
"""
from __future__ import annotations

import argparse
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
    "\u202E": "U+202E RIGHT-TO-LEFT OVERRIDE (Trojan Source)",
    "\u202D": "U+202D LEFT-TO-RIGHT OVERRIDE",
    "\u2066": "U+2066 LEFT-TO-RIGHT ISOLATE",
    "\u2067": "U+2067 RIGHT-TO-LEFT ISOLATE",
    "\u2069": "U+2069 POP DIRECTIONAL ISOLATE",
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
    except (tokenize.TokenError, IndentationError):
        pass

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
                        f"Ambiguous ISO 80000-2 SI unit token {m.group(0)!r} ('Ms' = megaseconds; use 'm s' or 'ms')",
                    )
                )
    return findings


def scan_paths(paths: List[Path], exts: Set[str]) -> tuple[int, List[Finding]]:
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
            try:
                text = fp.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            if fp.suffix == ".py":
                all_findings.extend(scan_python_file(fp, text))
            all_findings.extend(scan_generic_text(fp, text, check_si=(fp.suffix in {".md", ".tex", ".rst"})))
    return scanned, all_findings


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="mathlint: Unicode math homograph, PEP-3131 NFKC, and SI unit linter")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    scanned, findings = scan_paths(args.paths, {".py", ".md", ".tex", ".rst"})
    if args.json:
        print(json.dumps({"scanned_files": scanned, "finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.message}")
        print(f"Scanned {scanned} files; {len(findings)} findings.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
