# mathlint — Catch Invisible Unicode, PEP-3131 Collisions & `10⁹×` Unit Errors

> **Navigation:** [`TheCosmicPattern`](https://github.com/TheCosmicPattern/TheCosmicPattern) › [Scene Atlas: Unchanged addresses](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/ATLAS.md#can-an-unchanged-address-make-a-difference) › **`mathlint`** · [Rules (`#rules`)](#rules) · [Real-Repo Scan](#measured-on-real-repositories) · Peers: [`START_HERE` §4](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/START_HERE.md#4-invisible-text-tricks--silent-wrapping) · [`dossiers` `OP_20`](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#what-can-the-spaces-and-digits-discern-together) · [`axioms` `F1_16_LIES`](https://github.com/TheCosmicPattern/axioms/blob/main/shipping_pack/F1_16_LIES.md)

**Two visibly different Python names (`φ` vs. `ϕ`, or decomposed vs. precomposed letters) silently collapse into one identifier under PEP-3131, and a single uppercase slip (`ms` → `Ms`) multiplies a duration by `1,000,000,000`.** A zero-dependency Python `3.9+` static analyzer (CLI + `pre-commit` hook) for Unicode identifier collisions, invisible mathematical operators, bidirectional controls, and SI-prefix mistakes — reporting source locations and unreadable files explicitly without silently rewriting text. The spelling, normalized identifier, unit and syntactic role are different readings; agreement under one does not establish agreement under the others.

```text
# demo.py:   ϕ = 1  /  φ = 2
$ python3 -B mathlint.py demo.py
demo.py:1: [ML001-PEP3131-COLLISION] Distinct identifiers normalize to 'φ' under PEP-3131 NFKC. 'φ' at 2:1 | 'ϕ' at 1:1
Scanned 1 file (0 incomplete, 1 attempted), 0 unresolved paths, 1 findings.
```

**Which uses of a name survive the change?** In Python, assigning `ϕ = 1` and then `φ = 2` leaves both identifier expressions reading 2. The string keys in `{"ϕ": 1, "φ": 2}` still select different entries. A spelling change that preserves identifier lookup can alter a dictionary lookup in the very same program. [Substitution depends on the surrounding expression](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/RESEARCH.md#which-identifications-survive-further-relating). A finding preserves both source positions for that review.

The source position itself can return as data. After the two assignments, the expression `f"{ϕ=}"` emits `ϕ=2` while `f"{φ=}"` emits `φ=2`. Python reads the same binding and prints two different labels. Here one occurrence participates in both operations. Preserving the identifier table alone cannot justify the edit.

> **Inspect directly:** [`mathlint.py`](mathlint.py) (`0` external dependencies) · [`tests/test_mathlint.py`](tests/test_mathlint.py) (`24/24` passing, incl. failing twins for every rule `ML000–ML004`) · [8-Repo Scan Results](#measured-on-real-repositories)

---

<a id="rules"></a>

## Outstanding Catches & Rules (`ML000–ML004`)

Run `python3 -B mathlint.py path/to/repo` (`0` dependencies; audited **`1,092` files across 8 repositories** in one pass, isolating the single deliberate `U+2061` example in [Measured on Real Repositories](#measured-on-real-repositories)):

| Rule | Target | Headline Catch & Exact Scope | CLI Flag |
|---|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Distinct spellings (`φ` vs. `ϕ`, precomposed vs. decomposed accents) normalizing to one Python identifier — including inside nested f-strings, attributes, keyword args, and lambdas (literal text, escaped braces, binding analysis, and soft keywords are outside scope). | `--cross-file .` |
| `ML002-HOMOGRAPH-ID` | `.py` | Listed Cyrillic look-alikes in identifiers, plus selected Greek look-alikes (such as omicron) mixed with Latin letters (pure Greek identifiers are outside the mixed-name rule). | default |
| `ML003-INVISIBLE-OP` | `.py`, `.md`, `.tex`, `.rst` | Pinpoints zero-width marks (`U+200B`–`U+200D`, `U+2060`, `U+FEFF`), invisible MathML operators (`U+2061`–`U+2064`), and bidirectional Trojan-Source controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) in decoded text (a joiner may be intentional in words/emoji; leading Python UTF-8 BOM is consumed on decode). | default |
| `ML004-SI-AMBIGUITY` | `.md`, `.tex`, `.rst`, + Python prose | Flags column-exact `10⁹×` milli/mega unit shifts (`ms` vs. `Ms`, plus `mHz`/`MHz`, `mS`/`MS`, `mW`/`MW`, grouped digits, and narrow no-break spaces; in `M s`, the prefix stands alone). | `--unit-case` / `--python-time-units` |
| `ML000-UNREADABLE` | `.py`, `.md`, `.tex`, `.rst` | Never passes an uninspected file: reports decoding, PEP-263, tokenizer, directory-permission, or named-pipe failures explicitly and prints `attempted_files = scanned_files + unreadable_files`. | `--json` / default |

Findings ask for inspection rather than silently modifying files, and a detected character is not automatically an error (the single finding in the 8-repo scan was an intentional `U+2061` demonstration). Conversely, unflagged ordinary spacing can still change arithmetic commitments: [arbitrary digit-block readings in `dossiers`](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#what-can-the-spaces-and-digits-discern-together) can pin digits and even an unknown radix without any unusual code point — a question outside static syntax scanning.

---

## Install & Usage

```bash
python3 -m pip install --no-deps -e .
mathlint path/to/repo
mathlint --json path/to/repo
mathlint --cross-file .
mathlint --unit-case path/to/repo
```

Exit code `1` means there are findings, including incomplete inputs. Exit code `0` means no findings among the selected inputs — check the printed counts before interpreting it. Directories are searched recursively for `.py`, `.md`, `.tex`, and `.rst`; hidden subdirectories, directory symlinks encountered during descent, and bytecode caches are skipped (unless a hidden directory is passed explicitly). Repeated traversal of the same absolute path is deduplicated; distinct path spellings (including symlinks) and distinct files with equal bytes are never merged.

### What does zero mean here?

An empty directory and a directory that could not be opened both yield zero scanned files, yet only the first warrants an empty inventory — the exact same separation between an **unread channel** and a **measured zero** formalized in [`TheCosmicPattern`](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/RESEARCH.md) (`4` vs. `2` minimal marks) and `comparison_rows()` (`hit` / `excluded` / `open`) in [`axioms`](https://github.com/TheCosmicPattern/axioms). The second emits `ML000` and appears in the JSON field `unresolved_paths` with no invented file count. A missing named Python file counts as one known attempt (`attempted_files = scanned_files + unreadable_files`). A named pipe called `incoming.py` likewise counts as one incomplete input without ever opening the pipe or blocking on a writer. Similarly, `ML001`–`ML004` catch places where silent normalization collapses an observable spelling (`φ` vs. `ϕ`, `ms` vs. `Ms`, or Greek `Π/π` bit-5 XOR jump `0x20 → 0x60`) by discarding its relocated encoding or unit dual.

### What does a reported location mean?

For quantities with grouped digits, the diagnostic quotes the sign and all groups and points to the unit (e.g. the narrow no-break space inside `−12 345.5` is part of the number, separate from the space before the unit).

- `--python-time-units` checks `Ms` and `M s` after numbers in Python comments and strings with space/tab separators (preserving distinct source columns on the same line); `--unit-case` widens this to milli/mega hertz, siemens, watts, and Unicode whitespace such as narrow no-break space (the default Python scan omits both).
- `--cross-file` catches collisions where one module defines `φ` and another references `ϕ` inside an f-string (where single-file scans pass), keeping already verified locations even when tokenization halts later in a file.
- Lines and columns are 1-based in source characters. Every observed spelling and position is preserved (including decomposed vs. precomposed spellings and tokenizer continuations) so reviewers can distinguish attributes (`obj.name`), keyword arguments (`call(name=1)`), lambda parameters (`lambda name: 0`), and literal text. On older Python parsers that fold f-string identifiers into literal text, `mathlint` reparses a modified copy to isolate which expression name changed, emitting `ML000` if a location remains unresolved.

Even in a file with zero lint findings, ordinary spacing can participate in the calculation ([worked repunit spacing example](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#when-do-different-spacings-first-yield-the-same-sum) · [reviewing source positions in context](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/plugins/presentation-accountability/skills/presentation-accountability/SKILL.md)).

### `pre-commit` Hook

Register in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/TheCosmicPattern/mathlint
    rev: 4436a478f9079b05e1b428253a9e9895052290d0
    hooks:
      - id: mathlint
```

Run `pre-commit run mathlint --all-files` to scan tracked `.py`, `.md`, `.tex`, and `.rst` files (extensionless Python scripts are skipped). For Python time units, pass `args: [--python-time-units, '--']` (the trailing `--` guards filenames starting with `--`). For cross-file checks, set `pass_filenames: false` and `args: [--cross-file, src, tests]`.

---

## Measured on Real Repositories

Historical scan from 2026-12-06 (prior to counting repeated invisible characters per line individually and separating incomplete tokenization from completed scans):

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

The single `ML003` finding located an intentional invisible function-application character (`U+2061`) between `cos` and `x` on a notation page in `dossiers`. Estimating false-positive rates (`FP/(FP+TN)`) or false-alarm proportions (`FP/(FP+TP)`) requires independent labels across unflagged files too; this table records scan counts only.

---

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

Licensed under [Apache-2.0](LICENSE). Typed absence separation (`typed_absence_non_collapse`) and false-join detection (`coarsened_sum_false_join_count`) are formalized in [`relational-distinction`](https://github.com/TheCosmicPattern/relational-distinction) (bare-`Init` Lean 4 core · [`CROSS_KERNEL_MAP.md`](https://github.com/TheCosmicPattern/relational-distinction/blob/main/lean/CROSS_KERNEL_MAP.md)).

[Explore connected scenes](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/ATLAS.md#can-an-unchanged-address-make-a-difference) · [Workshop Root (`TheCosmicPattern`)](https://github.com/TheCosmicPattern/TheCosmicPattern)
