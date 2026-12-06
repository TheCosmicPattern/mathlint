# `mathlint`

Zero-dependency Python (`>= 3.9`) linter for Unicode math homographs, PEP-3131 NFKC identifier collisions, invisible MathML/bidirectional operators, and ISO 80000-2 SI unit case-space ambiguities.

## Rules

| Rule | Target | What It Catches |
|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Distinct raw identifiers (e.g. `U+03D5` straight phi vs `U+03C6` loopy phi) that silently collapse to the same name under Python's PEP-3131 NFKC normalization. |
| `ML002-HOMOGRAPH-ID` | `.py` | Cross-script Cyrillic lookalikes inside Python identifier tokens. |
| `ML003-INVISIBLE-OP` | `.py`, `.md`, `.tex`, `.rst` | Invisible MathML operators (`U+2061`–`U+2064`) and bidirectional override/isolate controls (`U+202D`, `U+202E`, `U+2066`, `U+2067`, `U+2069`). |
| `ML004-SI-AMBIGUITY` | `.md`, `.tex`, `.rst` | Ambiguous numeric SI unit tokens `Ms` / `M s` (megaseconds vs `ms` milliseconds or `m s` meter-seconds). |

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

## Measured False-Positive Rate

Measured across three public `TheCosmicPattern` repositories (`59` `.py`, `.md`, `.tex`, and `.rst` files total):

| Repository | Files Scanned | Findings | False-Positive Rate |
|---|---:|---:|---:|
| `TheCosmicPattern/prismatic-lens` | 8 | 0 | 0.0% |
| `TheCosmicPattern/exact-residuals` | 32 | 0 | 0.0% |
| `TheCosmicPattern/kernels` | 19 | 0 | 0.0% |
| **Total** | **59** | **0** | **0.0%** |

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

Licensed under [Apache-2.0](LICENSE).

## Living Open-Source Engineering

*"The universe is open source now."* This is an iterative software and analytical-engineering project, not a frozen academic paper — continuously refined following the minimal packing relations until no findings remain. Anyone is welcome to use, fork, or adapt this work; please **reference back** and **feed findings, counterexamples, or improvements back in**.
