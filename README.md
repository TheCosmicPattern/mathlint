# mathlint — catch invisible notation errors

A dependency-free static analyzer for Unicode identifier collisions, invisible mathematical notation, bidirectional controls and SI-prefix mistakes. It reports the source location and character, without automatically changing the text.

**Two visibly different Python names can become the same identifier. One changed letter in a time unit—`ms` to `Ms`—changes its value by a factor of `1,000,000,000`.** Both are detectable at the source before they enter a mathematical document or code review.

Run `python3 -B mathlint.py path/to/repo` with Python `3.9+`; there are no external dependencies. Findings ask for inspection rather than rewriting the source, and unreadable files are reported explicitly. The [rules below](#rules) state the covered characters and file types. An unflagged spacing can still change the native calculation: [arbitrary digit-block readings](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#what-can-the-spaces-and-digits-discern-together) can discern the digits and even the unknown radix without any unusual code point. This static analyzer does not test those arithmetic commitments.

The [historical scan](#measured-on-real-repositories) illustrates why a detected character is not necessarily an error: its only finding was a deliberate demonstration of an invisible operator.

## Rules

| Rule | Target | What It Catches |
|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Distinct raw identifier spellings (e.g. `U+03D5` straight phi vs `U+03C6` loopy phi) that collapse under Python’s PEP-3131 NFKC normalization. Hard keywords are not identifiers. On Python versions with opaque f-string tokens, replacement-field identifiers—including attribute names, keyword arguments and lambda parameters—are recovered from verified parser byte locations; literal portions are not names. Contextual soft keywords and full binding analysis are outside this rule. |
| `ML002-HOMOGRAPH-ID` | `.py` | Listed Cyrillic lookalikes inside Python identifiers, including entirely Cyrillic names. A finding does not establish disguise or intent. |
| `ML003-INVISIBLE-OP` | `.py`, `.md`, `.tex`, `.rst` | Invisible MathML operators (`U+2061`–`U+2064`) and all nine bidirectional embedding, override and isolate controls of Trojan Source, CVE-2021-42574 (`U+202A`–`U+202E`, `U+2066`–`U+2069`). |
| `ML004-SI-AMBIGUITY` | `.md`, `.tex`, `.rst` | Reports the column of the unit after a number. In `Ms`, the attached prefix means mega: a megasecond contains a billion milliseconds. In `M s`, the prefix stands alone. Confirm the intended unit in context. |
| `ML000-UNREADABLE` | `.py`, `.md`, `.tex`, `.rst` | A file that cannot be read or decoded (a Python file in the encoding its PEP 263 declaration names, UTF-8 otherwise), or that the tokenizer cannot read, is reported rather than passed; every run prints how many files it attempted, inspected and could not read. A file not inspected is not a file found clean. |

## Install & Usage

```bash
python3 -m pip install --no-deps -e .
mathlint path/to/repo
mathlint --json path/to/repo
```

Exit code 1 means there are findings, including incomplete inputs. A zero means no findings among the selected inputs. Check the counts before interpreting it. Directories are searched recursively for the four suffixes above. Hidden subdirectories, directory symlinks encountered during descent and bytecode caches are skipped. You can pass a hidden directory explicitly. Repeated traversal of the same absolute path is deduplicated. Distinct path spellings, including symlink paths, and distinct files with equal bytes are not merged.

### What does zero mean here?

An empty directory and a directory that could not be opened both provide zero files to inspect. Only the first warrants an empty inventory. The second produces ML000 and appears in the JSON field `unresolved_paths`. Its unknown contents contribute no invented file count. A missing named Python file is one known attempt. For known attempts, `attempted_files = scanned_files + unreadable_files`.

### What does a reported location mean?

If tokenization stops, the file counts as incomplete. A repeated invisible operator later on the same line can still produce two ML003 findings from the decoded text. Collision reports retain every observed spelling and position. Line and column numbers start at one and columns count source characters. The tokenizer exposes candidate identifier starts; contiguous Python identifier continuations in the actual physical source are retained even when the tokenizer divides them. For example a decomposed accented letter followed by `x1` may normalize to the same whole name as a precomposed accented letter followed by `x1`. A string or comment containing that spelling is not the same identifier occurrence. Equal normalized spellings alone say nothing about shared scope, receiver, call signature or intent. `obj.name`, `call(name=1)` and `lambda name: 0` are distinct grammatical commitments even when their identifier spellings agree. The same applies to an unchanged spelling or an unflagged space: its commitment can vary with surrounding or remote occurrences. In the [space-separated repunit calculation](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#when-do-different-spacings-first-yield-the-same-sum), every single gap toggle changes the sum, but changes at several gaps can be jointly governed by a gap left untouched. Use the [shared presentation-accountability skill and optional raw-span review](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/plugins/presentation-accountability/skills/presentation-accountability/SKILL.md) to investigate those actual relations. Neither this linter nor a byte-coverage check decides their meaning.

### `pre-commit` Hook

In `.pre-commit-config.yaml`, register the hook under `repos`.

```yaml
repos:
  - repo: https://github.com/TheCosmicPattern/mathlint
    rev: 0cb4b735836a8fa9bda44856b8c8fe2dba3a1f5f
    hooks:
      - id: mathlint
```

Run `pre-commit run mathlint --all-files` to scan the tracked `.py`, `.md`, `.tex` and `.rst` files. An extensionless Python executable lies outside the scanner's current scope and the hook skips it.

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

The one finding is `ML003` on a notation page that writes `cos`, a real `U+2061` and `x` to show what an invisible operator is: the character is there, so the rule is right, and the page means it. A linter cannot tell a mention from a use, so a hit is a place to look, not a verdict. To measure false positives, first define the event. Detecting a real code point and detecting an unintended use are different tasks. For the second, choose a unit such as a file and label intended uses independently, including unflagged files. The false-positive rate divides false alarms by all actual negatives, `FP/(FP+TN)`. Dividing by flagged files gives the false discovery proportion, `FP/(FP+TP)`. This scan did not establish those labels. What the table shows is what the linter reports on 1,092 files of mathematical code and prose: one place to look.

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

Licensed under [Apache-2.0](LICENSE).

[Explore connected scenes](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/ATLAS.md#can-an-unchanged-address-make-a-difference) · [Workshop map](https://github.com/TheCosmicPattern/TheCosmicPattern).
