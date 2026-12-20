# Usage

Complete command-line reference and common workflows.

---

## 1. Command-line synopsis

```
python rpda.py <binary_path> [options]
python rpda.py --batch <directory> [options]
python rpda.py --tui <binary_path>
python rpda.py --explain <binary_path>
python rpda.py --show <sha256> [--tui]
python rpda.py --history
python rpda.py --search <query> | --search-ioc <value> | --search-family <name>
```

## 2. Full flag reference

### 2.1 Positional and output

| Flag                 | Type | Default             | Description                                       |
| -------------------- | ---- | ------------------- | ------------------------------------------------- |
| `binary_path`        | path | _(required)_        | Binary to analyze, or directory in `--batch` mode |
| `-o`, `--output-dir` | dir  | `./analysis_output` | Where artifacts are written                       |
| `-x`, `--run-tag`    | str  | _(none)_            | Tag for this run: `analysis-<tag>.json`           |
| `--max-functions`    | int  | `1000`              | Maximum functions to analyze per binary, including batch samples |

### 2.2 Rules and signatures

| Flag                | Type | Default     | Description                                                       |
| ------------------- | ---- | ----------- | ----------------------------------------------------------------- |
| `--rules`           | dir  | _(none)_    | Directory with `*.yaml`, `*.yml`, or `*.json` rules + playbooks   |
| `--signatures-dir`  | dir  | `signatures`| Directory with `malware_families.yaml` and `behavioral_patterns.yaml` |
| `--no-playbooks`    | flag | off         | Skip behavioral-family matching                                   |

### 2.3 Threat classification

| Flag                     | Type | Default | Description                                                         |
| ------------------------ | ---- | ------- | ------------------------------------------------------------------- |
| `--no-threat`            | flag | off     | Skip threat classification (also disables playbooks)                |
| `--no-attack-chain`      | flag | off     | Skip attack chain narrative (kill-chain ordered)                    |

### 2.4 String decryption

| Flag             | Type | Default | Description                                |
| ---------------- | ---- | ------- | ------------------------------------------ |
| `--no-decrypt`   | flag | off     | Skip auto-decrypt of XOR-encrypted strings |
| `--decrypt-max`  | int  | `20`    | Maximum number of plaintexts to recover    |

### 2.5 Suppression

| Flag              | Type | Default | Description                                                       |
| ----------------- | ---- | ------- | ----------------------------------------------------------------- |
| `--no-suppress`   | flag | off     | Do NOT suppress findings classified as benign capacity            |

### 2.6 Storage and history

| Flag              | Type | Default | Description                                              |
| ----------------- | ---- | ------- | -------------------------------------------------------- |
| `--save`          | flag | **on**  | Save to local DB (default: yes, use `--no-save` to skip) |
| `--no-save`       | flag | off     | Do NOT save to DB                                        |
| `--db-dir`        | dir  | `~/.rpda` | Override DB directory                                    |
| `--history`       | flag | off     | List recent analyses and exit                            |
| `--history-limit` | int  | `20`    | Number of history entries                                |
| `--show`          | sha  | _(none)_| Show a saved report and exit                             |
| `--search`        | str  | _(none)_| Search saved strings (FTS5) and exit                     |
| `--search-ioc`    | str  | _(none)_| Search saved IOCs and exit                               |
| `--search-family` | str  | _(none)_| Search saved samples by family and exit                  |

### 2.7 TUI

| Flag     | Type | Default | Description                                              |
| -------- | ---- | ------- | -------------------------------------------------------- |
| `--tui`  | flag | off     | Open interactive TUI after analysis                      |
| `--editor` | path | _(none)_| External editor for `O` action (overrides `$RPDA_EDITOR`, config, `$EDITOR`) |

### 2.8 Explain mode

| Flag        | Type | Default | Description                                              |
| ----------- | ---- | ------- | -------------------------------------------------------- |
| `--explain` | flag | off     | Print detailed step-by-step verdict reasoning            |

### 2.9 Harnesses

| Flag                 | Type  | Default | Description                                     |
| -------------------- | ----- | ------- | ----------------------------------------------- |
| `--gen-harnesses`    | flag  | off     | Generate C fuzzing harness per high-confidence finding |
| `--harness-min-conf` | float | `0.8`   | Minimum confidence for a harness                |

### 2.10 Delta analysis

| Flag        | Type | Default  | Description                                |
| ----------- | ---- | -------- | ------------------------------------------ |
| `--compare` | path | _(none)_ | Compare with a previous `analysis-*.json`  |

### 2.11 YARA / Ghidra

| Flag          | Type | Default         | Description                                       |
| ------------- | ---- | --------------- | ------------------------------------------------- |
| `--gen-yara`  | flag | off             | Generate a YARA rule                              |
| `--yara-name` | str  | `rpda_<binary>` | Custom rule name                                  |
| `--ghidra`    | flag | off             | Export bookmarks/comments as a Ghidra `.py` script |

### 2.12 ESIL emulation

| Flag              | Type            | Default  | Description                                    |
| ----------------- | --------------- | -------- | ---------------------------------------------- |
| `--emulate`       | addr            | _(none)_ | Emulate function at this address               |
| `--emulate-arg`   | `REG=VAL`       | _(none)_ | Set a register before emulation. Repeatable    |
| `--emulate-mem`   | `ADDR=DATA`     | _(none)_ | Write bytes to memory before emulation. Repeatable |
| `--emulate-dump`  | `REG` or `ADDR` | _(none)_ | Dump 64 bytes from register/address            |
| `--emulate-steps` | int             | `2000`   | Maximum ESIL steps                             |

### 2.13 Batch mode

| Flag      | Type | Default | Description                                    |
| --------- | ---- | ------- | ---------------------------------------------- |
| `--batch` | flag | off     | Analyze every regular file in `binary_path`    |

### 2.14 LLM verification

| Flag                  | Type | Default                    | Description                                        |
| --------------------- | ---- | -------------------------- | -------------------------------------------------- |
| `-L`, `--llm`, `--L`  | flag | off                        | Enable LLM verification (requires `llm_verify.py`) |
| `--llm-top`           | int  | `10`                       | Send top-N findings to the LLM                     |
| `--llm-max-lines`     | int  | `300`                      | Maximum pseudocode lines per call                  |
| `--llm-model`         | str  | `qwen3-colibri`            | Model name                                         |
| `--llm-url`           | url  | `http://127.0.0.1:8000/v1` | Base URL                                           |
| `--llm-api-key`       | str  | _(empty)_                  | API key (empty = no Authorization)                 |
| `--llm-timeout`       | int  | `600`                      | Per-call timeout in seconds                        |
| `--llm-no-tools`      | flag | off                        | Disable tool calling                               |
| `--llm-tool-rounds`   | int  | `3`                        | Max tool-call rounds                               |
| `-V`, `--llm-verbose` | flag | off                        | Show LLM reasoning, tool calls, raw JSON           |
| `--llm-stream`        | flag | off                        | Stream tokens in real time (SSE)                   |
| `--llm-audit`         | flag | off                        | Second pass to find _other_ vulnerabilities        |
| `--llm-audit-only`    | flag | off                        | Only audit (skip verification)                     |

### 2.15 Dynamic verification (Valgrind for ELF, emulation for PE)

| Flag                        | Type  | Default       | Description |
| --------------------------- | ----- | ------------- | ----------- |
| `--dynamic-verify`          | flag  | off           | Run the binary under Valgrind and attach evidence to findings |
| `--dynamic-backend`         | str   | `auto`        | `auto` (ELF→valgrind, PE→emulation), `valgrind`, `emulate`, `wine` (PE: real run under sandboxed Wine) |
| `--dynamic-sandbox`         | str   | `auto`        | `auto`, `bwrap`, `firejail`, `docker`, `none` (auto picks the first installed) |
| `--dynamic-unsafe`          | flag  | off           | Allow running with NO sandbox (refused for suspicious samples regardless) |
| `--dynamic-allow-malware`   | flag  | off           | Allow executing samples with a SUSPICIOUS or worse verdict (sandbox required) |
| `--dynamic-yes`             | flag  | off           | Skip the `[y/N]` confirmation |
| `--dynamic-timeout`         | int   | `60`          | Seconds per run: Valgrind scenario, emulation or Wine (process group is killed on expiry; a Wine exit code 124 means it was ended by this timeout) |
| `--dynamic-wine`            | flag  | off           | PE: also EXECUTE the sample under sandboxed Wine (+relay API trace) next to the emulation; works even if the emulator is not installed. Suspicious samples need `--dynamic-allow-malware` |
| `--dynamic-wine-gui`        | flag  | off           | PE: like `--dynamic-wine`, but with a VISIBLE window (nested X server, Xephyr) so you can interact with GUI programs. Needs bwrap, Xephyr and a graphical session; the run lasts at least 300 s or until you close the window |
| `--dynamic-no-deep`         | flag  | off           | Emulation: do not call suspicious functions directly after an early stop (deep pass) |
| `--dynamic-input`           | file  | _(none)_      | Seed input file; repeatable. Use `@@` in `--dynamic-args` as its path |
| `--dynamic-args`            | str   | _(empty)_     | Extra argv (shlex-split) |
| `--dynamic-no-mutations`    | flag  | off           | Disable the built-in input mutations |
| `--dynamic-max-scenarios`   | int   | `8`           | Cap on scenarios run |
| `--dynamic-image`           | str   | `rpda-valgrind` | Docker image containing valgrind |
| `--dynamic-base`            | hex   | _(auto)_      | Force the load base used to map runtime addresses |

Examples: `python rpda.py ./t --dynamic-verify --dynamic-args "u"` (ELF);
`python rpda.py ./sample.exe --dynamic-verify --dynamic-yes` (PE, emulated);
`python rpda.py ./sample.exe --dynamic-verify --dynamic-wine --dynamic-yes` (PE, emulated + real run under Wine);
`python rpda.py ./app.exe --dynamic-verify --dynamic-wine-gui` (PE, interactive window).
Details, states and limits: [DYNAMIC_ANALYSIS.md](DYNAMIC_ANALYSIS.md).

### 2.15b Report detail

| Flag              | Type | Default | Description |
| ----------------- | ---- | ------- | ----------- |
| `--show-all-data` | flag | off     | Do not truncate data in reports: every extracted script behaviour with evidence, all emulation/Wine events, calls, accesses and per-family API lists in the cross-reference table |

### 2.16 Environment variables

| Variable             | Default                    | Equivalent flag    |
| -------------------- | -------------------------- | ------------------ |
| `RPDA_LLM_URL`       | `http://127.0.0.1:8000/v1` | `--llm-url`        |
| `RPDA_LLM_API_KEY`   | _(empty)_                  | `--llm-api-key`    |
| `RPDA_LLM_MODEL`     | `qwen3-colibri`            | `--llm-model`      |
| `RPDA_LLM_TIMEOUT`   | `600`                      | `--llm-timeout`    |
| `RPDA_LLM_TOP`       | `10`                       | `--llm-top`        |
| `RPDA_LLM_MAX_LINES` | `300`                      | `--llm-max-lines`  |
| `RPDA_EDITOR`        | _(none)_                   | `--editor`         |
| `RPDA_WINE`          | first `wine` in `PATH`     | _(none)_ path of the Wine binary used by `--dynamic-wine` |

---

## 3. Custom rules, playbooks, signatures

### 3.1 File formats

Accepted: `*.yaml`, `*.yml`, `*.json`.

If filename is `playbooks.yaml`, `playbooks.yml`, or `playbooks.json` → playbook file.
Else → rule file.

For signatures: `--signatures-dir` expects `malware_families.yaml` and
`behavioral_patterns.yaml` (or `.json`).

### 3.2 Rule schema

Same as before.

### 3.3 Valid `type` values

Same as before.

### 3.4 Playbook schema (both supported)

**New (recommended)**:

```yaml
playbooks:
  - name: my_dropper
    category: Dropper
    description: Writes payload + is packed
    requires_all:
      - any_of: [file_io, shellcode]
      - any_of: [packing, overlay]
    min_support: 2
    confidence_range: [0.60, 0.90]
    when_absent: [profile_installer]
```

**Legacy (still supported)**:

```yaml
playbooks:
  - name: my_rat_variant
    category: RAT
    description: Variant RAT
    requires_any: [network, persistence]
    boosts:
      - { category: injection, weight: 0.15 }
    min_signals: 2
```

Playbook confidence is capped by the verdict behind it: for non-`legit_*` playbooks, `evidence_support < 2`
limits it to 0.60, a score below 40 to 0.65 and below 21 to 0.50. The report notes when a match was limited.

Fields for new schema:

| Field              | Required | Description                                         |
| ------------------ | -------- | --------------------------------------------------- |
| `name`             | yes      | Identifier                                          |
| `category`         | yes      | Display name                                        |
| `description`      | yes      | One-liner                                           |
| `requires_all`     | yes      | List of conditions, all must be satisfied           |
| `min_support`      | no       | Minimum matched signals (default 1)                 |
| `when_absent`      | no       | If any of these signals present, skip               |
| `confidence_range` | no       | [lo, hi] to clamp confidence                        |

Conditions in `requires_all` can be:
- String signal name (`'network'`)
- `{any_of: [s1, s2]}`
- `{all_of: [...]}` (recursive)

### 3.5 Valid signal names

Signals are extracted from threat analysis by `_extract_signals_from_threat`:

`persistence`, `anti_debug`, `injection`, `shellcode`, `crypto`, `packing`,
`overlay`, `overlay_benign` (authenticode, installer, zip, manifest and AutoIt overlays), `anomalous_sections`, `entrypoint_anomaly`,
`network`, `registry`, `file_io`, `mutex`, `known_malware`,
`antirecovery`, `lateral`, `shell_string`, `serial_io`,
`profile_installer`, `profile_dotnet`, `profile_go`, `profile_rust`.

---

## 4. Workflows

### 4.1 Quick triage of an unknown binary

```bash
python rpda.py /tmp/unknown.exe -o ./out
less ./out/unknown.exe_<sha12>/resume-1.txt
```

Read the first 20 lines: profile, verdict, family, MITRE, IOCs, attack chain.

### 4.2 Interactive exploration (TUI)

```bash
python rpda.py --tui /tmp/unknown.exe -o ./out
```

Inside:

- Navigate tree with ↑↓ (auto-updates detail)
- `[`/`]` cycle panes, `w` cycle layout
- `K` comment function, `L` line comment, `N` rename, `V` var rename,
  `t` cycle tag
- `y` yank pseudocode (with var renames applied)
- `x` xrefs, `g` copy `goto` for Ghidra, `G` go to address
- `O` open in external editor, `I` import edits back
- `S`/`X`/`R`/`E` export to txt/c/r2/ghidra
- `H`/`J` history back/forward, `q` quit
- **RESUME** leaf (above the entry chain): the full printed report, same content,
  rendered as formatted Markdown (headings, key/value, nested lists)
- **VULNERABILITIES** leaf: how findings were verified (Valgrind/emulation,
  sandbox, scenarios) and a per-finding result table
- Function detail shows a *Dynamic verification* block when available

### 4.2b New workspace in the background

`Ctrl+W` opens a dialog: binary path, check-boxes (dynamic verification incl. Wine / interactive Wine, show all data, explain, YARA, harnesses, Ghidra,
LLM, skip threat/playbooks/decrypt/attack chain, do not suppress), mode, limits profile, max functions,
dynamic backend/argv/seed files, and a free-text field for any other rpda argument (e.g. `--rules ./rules`).
Start with the button or `Ctrl+S`. The analysis runs in a **separate process** (the TUI never freezes); the
sub-title shows how many are running and `Ctrl+O` opens the jobs panel (status, log tail, `[`/`]` switch,
`c` cancel). When it finishes, the report is loaded as a new workspace. Not allowed in this dialog:
`--tui --batch --show --history --search* --worktime --no-save --compare --emulate`. Logs go to
`<output-dir>/jobs/`. Up to 2 analyses run at once; running jobs are cancelled when you quit.
The new workspace is loaded from the saved report (cold); press `Ctrl+L` to attach a live analyzer.

### 4.3 Editor round-trip

1. Select a function in TUI
2. `O` — exports `<name>_0x<addr>.c`, opens in `$EDITOR`
3. Edit: add `// your note` (standalone or inline), or `// COMMENT : ...`
4. Save and exit editor
5. Back in TUI, press `I` (or `i`) — reimports edits
6. Verify: "Reimported N function(s)" notify, detail pane updates

**Accepted comment styles in the `.c` file**:

- `// note` on its own line → attaches to the next code line
- `foo(); // note` → attaches to that line
- `// note` inside header (between `// ADDRESS` and `// ===`) → function
  comment
- `// COMMENT : note` → explicit function comment

`[rpda]` prefix is optional (stripped if present).

### 4.4 Step-by-step verdict reasoning

```bash
python rpda.py --explain /tmp/unknown.exe -o ./out
```

Shows STEP 1-6 and CONSISTENCY CHECK.

### 4.5 Deeper triage with LLM

```bash
python rpda.py -L -V --llm-audit /tmp/unknown.exe -o ./out
less ./out/unknown.exe_<sha12>/resume_verified.txt
```

### 4.6 Malware sample with packing

If `resume.txt` reports `Packer: upx`:

```bash
upx -d /tmp/sample.exe -o /tmp/sample.unpacked
python rpda.py --gen-yara --tui /tmp/sample.unpacked -o ./out_unpacked
```

### 4.7 Post-patch audit (delta)

```bash
python rpda.py --compare ./out/analysis-1.json \
  /path/to/patched_binary -o ./out_patched
```

### 4.8 Analyze a whole directory

```bash
python rpda.py --batch ./samples -o ./batch_out --rules ./rules
```

### 4.9 Emulate a suspected decryptor

```bash
python rpda.py --emulate 0x401234 \
  --emulate-arg rdi=0x10000 \
  --emulate-mem 0x10000=Uryyb \
  --emulate-dump rdi \
  --emulate-steps 500 \
  /tmp/sample.exe -o ./out
```

### 4.10 Persist your analysis

```bash
# First run: saves to ~/.rpda/db.sqlite automatically
python rpda.py --tui /tmp/unknown.exe

# Later: review history
python rpda.py --history

# Reopen a specific analysis
python rpda.py --tui --show dbdf262ca964...

# Search across all analyses
python rpda.py --search "cmd.exe"
python rpda.py --search-ioc "185.220.101.5"
python rpda.py --search-family "WannaCry"
```

### 4.11 Combined everything

```bash
python rpda.py \
  -L -V --llm-stream --llm-audit \
  --gen-yara --gen-harnesses --ghidra \
  --rules ./rules \
  /tmp/sample.exe -o ./out
```

### 4.12 Dynamic verification

```bash
sudo apt install valgrind bubblewrap
python rpda.py ./target --dynamic-verify --dynamic-input seed.bin --dynamic-args "@@"
```

Read the `DYNAMIC VERIFICATION` section and the `Dynamic:` line under each
finding. `CONFIRMED` means a Valgrind error of a compatible kind occurred inside
that function. `NOT_REACHED` / `REACHED_CLEAN` are coverage facts for the inputs
you used, not proof of safety.

### 4.12b Windows programs: emulation, Wine and the cross-reference table

```bash
python rpda.py ./sample.exe --dynamic-verify --dynamic-wine --dynamic-yes --dynamic-timeout 120
```

The report then has: `EMBEDDED SCRIPT` (for AutoIt-compiled programs), the emulation block (API calls, behaviours,
coverage warning, deep pass), `WINE EXECUTION`, and a `CROSS-REFERENCE` table (static imports × script × emulation ×
Wine). Read it as coverage, not as proof: `0 observed` is not "absent". For interpreter-based programs (AutoIt) the
static imports describe the interpreter; weigh the script and dynamic columns. Add `--show-all-data` for the full lists.

If Wine shows no calls: the report prints why (Wine broken, stale Wine processes, timeout). Typical fixes:
`pkill wineserver`, one Wine only in `PATH` (or `RPDA_WINE=/usr/bin/wine`), `wine32` installed. Run rpda inside its
virtual environment (`./rpda`).

Interactive GUI programs:

```bash
python rpda.py ./app.exe --dynamic-verify --dynamic-wine-gui
```

A window (Xephyr) opens with the program running inside the sandbox; use it normally and close the window to finish.
The sample cannot see your real desktop, clipboard or network. For real malware use a disposable VM anyway.

### 4.13 Regression corpus

```bash
python tools/corpus.py --help     # see corpus/README.md
```

### 4.14 Ghidra export (bookmarks)

```bash
python rpda.py --ghidra /tmp/sample.exe -o ./out
# Then in Ghidra: Script Manager -> Run Script -> select out/<binary>_ghidra.py
```

---

## 5. Exit codes

| Code | Meaning                                         |
| ---- | ----------------------------------------------- |
| 0    | Success                                         |
| 1    | Invalid arguments, missing binary, or fatal error |

---

## 6. Recommended workflow

```bash
# 1. First pass — static only, fast
python rpda.py /tmp/sample.exe -o ./out

# 2. Read resume + attack chain
less ./out/sample.exe_<sha12>/resume-1.txt

# 3. Interactive exploration
python rpda.py --tui /tmp/sample.exe

# 4. Deep reasoning if unsure
python rpda.py --explain /tmp/sample.exe

# 5. Generate artifacts if suspicious
python rpda.py --gen-yara --gen-harnesses --ghidra /tmp/sample.exe -o ./out

# 6. LLM confirmation
python rpda.py -L -V --llm-audit /tmp/sample.exe -o ./out
```

---

## 7. Migration notes (from older versions)

- Output is now per-binary (`<name>_<sha12>/`) with numbered runs — old
  flat `analysis_YYYYMMDD_HHMMSS.json` files are not deleted but won't be
  produced anymore.
- `--save` is now the default. Use `--no-save` to disable.
- New `~/.rpda/` directory: config, DB, annotations.
- TUI requires `pip install textual`.
- `--no-attack-chain` disables the new section.
- `--explain` and `--tui` are new modes.
- `--editor` and `$RPDA_EDITOR` for editor integration.
- Old playbooks (with `requires_any` + `min_signals`) still work; new ones
  can use `requires_all` + `when_absent`.
- Signatures directory (`--signatures-dir`) is now expected by default at
  `./signatures/`.

> .NET: `--dynamic-backend mono` (or `wine`) runs managed assemblies for real in the sandbox; see DYNAMIC_ANALYSIS.md.
