# mathlint

Find Python names that collapse to one spelling, look-alike letters, invisible operators and possible unit errors. [Run without installing](#install--usage) · [Rules](#rules) · [What a zero means](#what-does-zero-mean-here) · [Tests](#verification)

## Which name changed?

Save this as `phase.py` and try to predict the three lines of output.

```python
ϕ = 1
φ = 2
print(ϕ, φ)
print({"ϕ": 1, "φ": 2})
print(f"{ϕ=} {φ=}")
```

Python looks up one name, so the first line gives `2 2`. The dictionary keeps two keys. The last line gives `ϕ=2 φ=2`. Each expression uses the shared name and quotes its own spelling.

```sh
python3 phase.py
python3 -B mathlint.py --name φ phase.py
```

The search locates six uses, including the two in the last line. The quoted keys are strings. **Exchange only the last two spellings.** Every value, spelling count and collision count survives. The two labels trade places. Which other edits preserve the calculation but change its [meaning in context](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/RESEARCH.md#which-identifications-survive-further-relating)?

`--name` shows Python identifier occurrences even without a collision. With `--json` inspect `normalized` and each entry of `occurrences` for its path, line, column and original spelling. Searching either phi gives both. Search for `ς` and `σ` separately. Case folding would merge the two sigmas. Python's identifier normalization keeps them apart.

<a id="outstanding-catches--rules-ml000ml004"></a>

## Rules

| Rule | Target | What It Catches |
|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Different spellings agree under Python's NFKC normalization. Inspect scope before inferring common binding. Includes names in f-string expressions. Excludes literal text, escaped braces and hard keywords. |
| `ML002-HOMOGRAPH-ID` | `.py` | Listed Cyrillic lookalikes in identifiers, and selected Greek lookalikes in names that also contain a Latin letter. A Greek omicron in a Latin name is reported. A Greek-only name is outside the mixed-name rule. |
| `ML003-INVISIBLE-OP` | All four suffixes | Zero-width marks (`U+200B`–`U+200D`, `U+2060`, `U+FEFF`), MathML operators (`U+2061`–`U+2064`) and bidirectional controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`). Decoding consumes a leading UTF-8 signature. A joiner can be intentional. |
| `ML004-SI-AMBIGUITY` | Prose, optionally Python | `Ms` is a megasecond, a billion milliseconds (`ms`). In `M s` the prefix stands alone. Confirm the intended unit. |
| `ML000-UNREADABLE` | All four suffixes and requested roots | Inspection was incomplete. Check the [counts and paths](#what-does-zero-mean-here). |

## Install & Usage

With Python 3.9 or later run `python3 -B mathlint.py path/to/repo`. To install the command in a development environment use `python3 -m pip install --no-deps -e .`.

```sh
mathlint --json path/to/repo
mathlint --cross-file src tests
mathlint --name φ --unit-case path/to/repo
```

Exit status 1 means findings, including incomplete inputs. Zero means no findings among the selected inputs. A lookup by itself adds no finding. The scanner leaves the source unchanged.

Directories supply `.py`, `.md`, `.tex` and `.rst` files. Python uses its declared encoding, defaulting to UTF-8. Other files use UTF-8. Descent skips hidden directories, directory symlinks and bytecode caches. Name a hidden root explicitly to include it. Repeating the same absolute path adds no observations. Distinct paths, including symlink spellings, can carry identical bytes.

### What does zero mean here?

An empty directory gives zero attempts and succeeds. If a directory cannot be listed, it gives zero known attempts, `ML000` and an entry in `unresolved_paths`. A missing `gone.py` counts as one incomplete attempt. A named pipe called `incoming.py` also counts once, without waiting for a writer.

`attempted_files = scanned_files + unreadable_files`. A directory containing only unsupported files can also give zero. [Test all four cases](tests/test_mathlint.py).

### What does a reported location mean?

Lines and columns start at one and count decoded source characters. In JSON, `column` locates a specific character or unit. A collision can span many locations. Use `--name` to recover them. Check the role at each use, including `obj.name`, `call(name=1)` and `lambda name: 0`. Combining marks can span tokens. On older Python versions mathlint changes a candidate in a parse-only copy of the f-string and checks which expression used it. An unresolved location gives `ML000`.

Try the [two copies and a link](https://github.com/TheCosmicPattern/mathlint/issues/1). Move an invisible operator one character in the copy. Every count can agree while one reported place changes. Compare the full list of paths, lines and columns, retaining repeats.

Put `f"{ϕ=}"` in one file and `φ = 2` in another. Each file scanned alone can pass. Use `--cross-file` on both. Leave an unfinished `x = (` on the next line of the first file. Its earlier occurrence still participates. The scan reports both the collision and the incomplete input.

For quantities, the diagnostic quotes all groups and points to the unit. In `−12 345.5` the narrow space belongs to the number. In Python comments and strings `--python-time-units` checks `Ms` and `M s` with space or tab separators. `--unit-case` also accepts Unicode whitespace and checks `mHz/MHz`, `mS/MS` and `mW/MW`. Both are off by default for Python.

[Ordinary spaces can change a sum](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#when-do-different-spacings-first-yield-the-same-sum). Whether several changes cancel can depend on a gap left untouched. The calculation needs its own check.

### `pre-commit` Hook

In `.pre-commit-config.yaml`, pin the implementation you inspected. This example uses the revision with `--name` and physical columns in JSON.

```yaml
repos:
  - repo: https://github.com/TheCosmicPattern/mathlint
    rev: 3faabdf0f39199809a4a348d7ff4405cbbbdc4ee
    hooks:
      - id: mathlint
```

Run `pre-commit run mathlint --all-files` to scan the tracked `.py`, `.md`, `.tex` and `.rst` files. An extensionless Python executable lies outside the scanner's current scope and the hook skips it.

With options use e.g. `args: [--python-time-units, '--']`. Keep the final `--` before filenames such as `--period.py`.

Two separate hook invocations cannot compare names across them. Set `pass_filenames: false` and `args: [--cross-file, src, tests]` to scan both directories together whenever a matching file triggers the hook. This includes unmodified files.

## Measured on Real Repositories

These are historical results from 2026-12-06, before repeated invisible characters on one line were counted individually and incomplete tokenization was separated from a completed scan.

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

The single finding located `U+2061` between `cos` and `x`, an intentional [function application](https://github.com/TheCosmicPattern/dossiers/blob/4c3432c/FIELDS/05_NOTATION/00_NOTATION_ATLAS.md#L41). To measure false alarms among flagged files, classify those files and compute `FP/(FP+TP)`. To estimate `FP/(FP+TN)` among genuinely clean files, inspect unflagged files too. Use the same labeling unit throughout.

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

[Tests and counterexamples](tests/test_mathlint.py) · [Character and unit checks](mathlint.py) · [Apache 2.0](LICENSE) · [Notice](NOTICE)

Follow the [different alphabets](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/START_HERE.md#4-invisible-text-tricks--silent-wrapping), [spacing and radix](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#what-can-the-spaces-and-digits-discern-together), [bit operations](https://github.com/TheCosmicPattern/axioms/blob/main/shipping_pack/F1_16_LIES.md), [formal absence and false joins](https://github.com/TheCosmicPattern/relational-distinction/blob/main/lean/CROSS_KERNEL_MAP.md) and [review of source positions](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/plugins/presentation-accountability/skills/presentation-accountability/SKILL.md) through the [workshop atlas](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/ATLAS.md#can-an-unchanged-address-make-a-difference).
