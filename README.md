# `mathlint`

**Why this exists:** Code, proofs, and technical specs silently lie whenever a parser or normalizer collapses two distinct symbols into one — Python PEP-3131 NFKC merges straight phi (`U+03D5`) and loopy phi (`U+03C6`), cross-script Cyrillic lookalikes slip past review, invisible MathML operators (`U+2061`–`U+2064`) and all nine Trojan Source bidi controls (`CVE-2021-42574`) disguise execution order, and `Ms` vs. `ms` shifts a physical quantity by $10^9\times$. Conservation of meaning breaks the moment raw distinctions are normalized away or unreadable files are quietly counted as clean.

**Checkable in one command (`python3 -B -W error -m unittest discover -s tests -v && python3 -B -W error mathlint.py .`):** `mathlint` (Python `>= 3.9`, `0` dependencies) catches all four classes (`ML001–ML004`) **and refuses to count an unreadable or undecodable file as scanned clean** (`ML000-UNREADABLE`). Measured across `1,092` real files in eight public repositories, it flagged `1` place to look (a notation page intentionally demonstrating `U+2061`) — treating every hit as a human review point rather than an automatic rewrite or a fabricated false-positive rate.

## Rules

| Rule | Target | What It Catches |
|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Distinct raw identifiers (e.g. `U+03D5` straight phi vs `U+03C6` loopy phi) that silently collapse to the same name under Python's PEP-3131 NFKC normalization. |
| `ML002-HOMOGRAPH-ID` | `.py` | Cross-script Cyrillic lookalikes inside Python identifier tokens. |
| `ML003-INVISIBLE-OP` | `.py`, `.md`, `.tex`, `.rst` | Invisible MathML operators (`U+2061`–`U+2064`) and all nine bidirectional embedding, override and isolate controls of Trojan Source, CVE-2021-42574 (`U+202A`–`U+202E`, `U+2066`–`U+2069`). |
| `ML004-SI-AMBIGUITY` | `.md`, `.tex`, `.rst` | `Ms` or `M s` after a number. `Ms` is the SI megasecond (SI Brochure, 9th ed.; ISO 80000-1), well defined but rare, and most often a case slip for `ms`, a value 10⁹ times smaller; `M s` is no SI symbol, `M` being a prefix without a unit. Flagged for a reader to confirm, never rewritten. |
| `ML000-UNREADABLE` | `.py`, `.md`, `.tex`, `.rst` | A file that cannot be read or decoded (a Python file in the encoding its PEP 263 declaration names, UTF-8 otherwise), or that the tokenizer cannot read, is reported rather than passed; every run prints how many files it attempted, inspected and could not read. A file not inspected is not a file found clean. |

## Install & Usage

```bash
python3 -m pip install --no-deps -e .
mathlint path/to/repo
mathlint --json path/to/repo
```

Exit code is `0` when clean and `1` when findings are present.

### `pre-commit` Hook

```yaml
- repo: https://github.com/TheCosmicPattern/mathlint
  rev: main
  hooks:
    - id: mathlint
```

## Measured on Real Repositories

Run on fresh clones of eight public `TheCosmicPattern` repositories, 2026-12-06 (`.py`, `.md`, `.tex` and `.rst` files):

| Repository | Files Scanned | Findings |
|---|---:|---:|
| `TheCosmicPattern/prismatic-lens` | 8 | 0 |
| `TheCosmicPattern/exact-residuals` | 32 | 0 |
| `TheCosmicPattern/kernels` | 19 | 0 |
| `TheCosmicPattern/axioms` | 79 | 0 |
| `TheCosmicPattern/dossiers` | 275 | 1 |
| `TheCosmicPattern/notes` | 15 | 0 |
| `TheCosmicPattern/collatz` | 655 | 0 |
| `TheCosmicPattern/Rubicon` | 9 | 0 |
| **Total** | **1,092** | **1** |

The one finding is `ML003` on a notation page that writes `cos`, a real `U+2061` and `x` to show what an invisible operator is: the character is there, so the rule is right, and the page means it. A linter cannot tell a mention from a use, so a hit is a place to look, not a verdict. No false-positive *rate* is claimed: a rate needs flagged cases to divide by, and one was flagged. What the table shows is what the linter reports on 1,092 files of mathematical code and prose: one place to look.

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

Licensed under [Apache-2.0](LICENSE).
