# mathlint — Catch Invisible Unicode, PEP-3131 Collisions & `10⁹×` Unit Errors

**Two visually distinct Python names (`φ` vs. `ϕ`, or decomposed vs. precomposed letters) normalize to the exact same identifier under PEP-3131, and a single uppercase slip (`ms` → `Ms`) multiplies a duration by `1,000,000,000`.** `mathlint` is a zero-dependency Python `3.9+` static analyzer (CLI + `pre-commit` hook) that pinpoints invisible mathematical operators, homograph look-alikes, bidi controls, cross-file identifier collisions, and SI-prefix mistakes without silently rewriting source files or hiding unreadable inputs.

## Headline Findings

| Capability | Bottom-Line Catch | Scope & Command | Rule |
|---|---|---|---|
| **Cross-File PEP-3131 Collisions** | Catches distinct spellings (`φ` vs. `ϕ`, precomposed vs. decomposed accents) that collapse to one Python identifier — including inside nested f-strings, attributes, keyword args, and lambdas across separate modules. | `mathlint --cross-file .` | [`ML001-PEP3131-COLLISION`](#rules) |
| **`10⁹×` SI-Prefix Case Errors** | Flags column-exact milli/mega shifts (`ms` vs. `Ms`, plus `mHz`/`MHz`, `mS`/`MS`, `mW`/`MW` under `--unit-case`) in Markdown, LaTeX, reStructuredText, and Python comments/strings, handling grouped digits and Unicode narrow no-break spaces. | `mathlint --unit-case path` | [`ML004-SI-AMBIGUITY`](#rules) |
| **Invisible MathML, Bidi & Homographs** | Pinpoints zero-width marks (`U+200B–200D`, `U+2060`, `U+FEFF`), invisible MathML operators (`U+2061–2064`), bidirectional Trojan-Source controls, and mixed Cyrillic/Greek look-alikes in identifiers. | `mathlint path/to/repo` | [`ML002` / `ML003`](#rules) |
| **Zero-Silent-Pass Accounting & Real Scan** | Separates empty directories from unreadable files/pipes (`attempted = scanned + unreadable`, never passing an uninspected file) and audited **`1,092` files across 8 repositories** in one pass, isolating the single deliberate `U+2061` example. | `mathlint --json .` + `pre-commit` | [`ML000-UNREADABLE`](#rules) · [Scan table](#measured-on-real-repositories) |

Run `python3 -B mathlint.py path/to/repo` with Python `3.9+`; there are no external dependencies. Findings ask for inspection rather than rewriting the source, and unreadable files are reported explicitly. The [rules below](#rules) state the covered characters and file types. An unflagged spacing can still change the native calculation: [arbitrary digit-block readings](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#what-can-the-spaces-and-digits-discern-together) can discern the digits and even the unknown radix without any unusual code point. This static analyzer does not test those arithmetic commitments.

The [historical scan](#measured-on-real-repositories) illustrates why a detected character is not necessarily an error: its only finding was a deliberate demonstration of an invisible operator.

## Rules

| Rule | Target | What It Catches |
|---|---|---|
| `ML001-PEP3131-COLLISION` | `.py` | Distinct identifier spellings with the same PEP-3131 normalized form. Names in f-string expressions count, including attributes, keyword arguments and lambda parameters. The same characters in literal text or escaped braces do not count. The rule reports source spellings and locations. Binding analysis and contextual soft keywords are outside its scope. |
| `ML002-HOMOGRAPH-ID` | `.py` | Listed Cyrillic lookalikes in identifiers, and selected Greek lookalikes in names that also contain a Latin letter. A Greek omicron in a Latin name is reported. A Greek-only name is outside the mixed-name rule. |
| `ML003-INVISIBLE-OP` | `.py`, `.md`, `.tex`, `.rst` | Reports the position of zero-width marks (`U+200B`–`U+200D`, `U+2060`, `U+FEFF`), invisible MathML operators (`U+2061`–`U+2064`) and bidi controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) in decoded text. A joiner can be intentional in a word or emoji. A leading Python UTF-8 encoding signature is consumed during decoding. |
| `ML004-SI-AMBIGUITY` | `.md`, `.tex`, `.rst`, plus Python prose with either unit option | Reports the column of the unit after a number. A megasecond (`Ms`) contains a billion milliseconds. In `M s`, the prefix stands alone. Confirm the intended unit in context. |
| `ML000-UNREADABLE` | `.py`, `.md`, `.tex`, `.rst` | A file that cannot be read or decoded (a Python file in the encoding its PEP 263 declaration names, UTF-8 otherwise), or that the tokenizer cannot read, is reported rather than passed; every run prints how many files it attempted, inspected and could not read. A file not inspected is not a file found clean. |

## Install & Usage

```bash
python3 -m pip install --no-deps -e .
mathlint path/to/repo
mathlint --json path/to/repo
mathlint --cross-file .
mathlint --unit-case path/to/repo
```

Exit code 1 means there are findings, including incomplete inputs. A zero means no findings among the selected inputs. Check the counts before interpreting it. Directories are searched recursively for the four suffixes above. Hidden subdirectories, directory symlinks encountered during descent and bytecode caches are skipped. You can pass a hidden directory explicitly. Repeated traversal of the same absolute path is deduplicated. Distinct path spellings, including symlink paths, and distinct files with equal bytes are not merged.

### What does zero mean here?

An empty directory and a directory that could not be opened both provide zero files to inspect. Only the first warrants an empty inventory. The second produces ML000 and appears in the JSON field `unresolved_paths`. Its unknown contents contribute no invented file count. A missing named Python file is one known attempt. For known attempts, `attempted_files = scanned_files + unreadable_files`.

A named pipe called `incoming.py` also counts as one incomplete input. Passing the pipe, its directory, or both reports the same path once. The scan does not open the pipe or wait for a writer.

### What does a reported location mean?

For a quantity written with grouped digits, the diagnostic quotes the sign and all groups and points to the unit. For example, the narrow no-break space in `−12 345.5` is inside the number. The space between that number and its unit is a separate part of the spelling.

Use `--python-time-units` to review `Ms` and `M s` after numbers in Python comments and strings with space or tab separators. A quoted duration and a comment on the same line have distinct source columns. Use `--unit-case` for a wider review that includes milli and mega spellings for hertz, siemens and watts, as well as Unicode whitespace such as a narrow no-break space. The wider option includes the narrower check. The default Python scan omits both unit checks.

Python normalizes the spellings `φ` and `ϕ` to the same identifier. If one module defines the first and a second module uses the other inside an f-string, each file alone can pass. Run `--cross-file` on both to see the original spellings and their locations. Inspect the import or binding at each location to decide whether they refer to the same object. Already verified locations remain in the report when tokenization stops later in a file.

Line and column numbers start at one. Columns count source characters. A decomposed accented letter followed by `x1` and its precomposed spelling can name the same Python identifier. The report keeps each observed spelling and position, including continuations split by the tokenizer. A reviewer can then check the role at each location. An attribute in `obj.name`, a keyword in `call(name=1)`, and a parameter in `lambda name: 0` have different roles. A spelling inside a comment or literal has another role again.

A file can yield both a finding and an incomplete scan. If tokenization stops, text inspection can still locate two invisible operators on the same line. Older Python parsers sometimes place an f-string identifier inside its literal text. On affected interpreters, mathlint reparses a copy of the token with a candidate spelling changed and checks which expression name changed. This distinguishes, for example, a printed phi from an identically spelled phi in a nested format field. An unresolved location still produces ML000.

Spacing can matter even in a file with no findings. In the repunit example, changing any single gap changes the sum. Whether several changes cancel can depend on a gap left untouched. The calculation establishes that dependence. [Worked spacing example](https://github.com/TheCosmicPattern/dossiers/blob/main/OPERATORS/OP_20_UNDERSCORE_BLANK_AND_SUBSCRIPT_SUPERSCRIPT_DOSSIER.md#when-do-different-spacings-first-yield-the-same-sum) · [Reviewing source positions in context](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/plugins/presentation-accountability/skills/presentation-accountability/SKILL.md)

### `pre-commit` Hook

In `.pre-commit-config.yaml`, register the hook under `repos`.

```yaml
repos:
  - repo: https://github.com/TheCosmicPattern/mathlint
    rev: 4436a478f9079b05e1b428253a9e9895052290d0
    hooks:
      - id: mathlint
```

Run `pre-commit run mathlint --all-files` to scan the tracked `.py`, `.md`, `.tex` and `.rst` files. An extensionless Python executable lies outside the scanner's current scope and the hook skips it.

To check time units in Python comments and strings, set `args: [--python-time-units, '--']` under `id: mathlint`. Keep the final `--` when supplying options: pre-commit appends the tracked filenames here, and a name such as `--period.py` is a valid path.

Cross-file review needs the relevant files together. For example, under `id: mathlint`, set `pass_filenames: false` and `args: [--cross-file, src, tests]` in a project with those directories. When a matching file triggers the hook, that invocation inspects both directories, including their unmodified files. Choose directories whose spellings you want to compare.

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

The notation page deliberately places the invisible function-application character (`U+2061`) between `cos` and `x`. The single ML003 finding located that character. Reading the example established why it was there.

Estimating how often the tool flags unintended usage requires independent labels for the same unit throughout the sample, including unflagged files. For file-level labels, the false-positive rate is `FP/(FP+TN)` and the proportion of flagged files that are false alarms is `FP/(FP+TP)`. The table records scan results only.

## Verification

```bash
python3 -B -W error -m unittest discover -s tests -v
python3 -B -W error mathlint.py .
```

Licensed under [Apache-2.0](LICENSE).

[Explore connected scenes](https://github.com/TheCosmicPattern/TheCosmicPattern/blob/main/ATLAS.md#can-an-unchanged-address-make-a-difference) · [Workshop map](https://github.com/TheCosmicPattern/TheCosmicPattern).
