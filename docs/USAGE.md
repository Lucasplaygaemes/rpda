# Usage

Complete command-line reference and common workflows. For a quick intro,
see the main README. For output interpretation, see
[OUTPUT.md](OUTPUT.md). For the internal pipeline, see
[ARCHITECTURE.md](ARCHITECTURE.md).
---

## 1. Command-line synopsis

```
python rpda.py <binary_path> [options]
python rpda.py --batch <directory> [options]
```

`binary_path` is required in single-file mode. In `--batch` mode it must
be a directory (each regular file inside is analyzed).
If neither is provided, RPDA prints usage and exits with code 1.
---

## 2. Full flag reference

### 2.1 Positional and output

| Flag                 | Type | Default             | Description                                       |
| -------------------- | ---- | ------------------- | ------------------------------------------------- |
| `binary_path`        | path | _(required)_        | Binary to analyze, or directory in `--batch` mode |
| `-o`, `--output-dir` | dir  | `./analysis_output` | Where artifacts are written                       |

### 2.2 Rules and playbooks

| Flag             | Type | Default  | Description                                                                                  |
| ---------------- | ---- | -------- | -------------------------------------------------------------------------------------------- |
| `--rules`        | dir  | _(none)_ | Directory containing `*.yaml`, `*.yml`, or `*.json` rule files and optional `playbooks.yaml` |
| `--no-playbooks` | flag | off      | Skip behavioral-family matching entirely                                                     |

### 2.3 Threat classification

| Flag          | Type | Default | Description                                                                                                   |
| ------------- | ---- | ------- | ------------------------------------------------------------------------------------------------------------- |
| `--no-threat` | flag | off     | Skip threat classification (packing/crypto/IOC/shellcode). Also disables playbooks (they need threat signals) |

### 2.4 String decryption

| Flag            | Type | Default | Description                                |
| --------------- | ---- | ------- | ------------------------------------------ |
| `--no-decrypt`  | flag | off     | Skip auto-decrypt of XOR-encrypted strings |
| `--decrypt-max` | int  | `20`    | Maximum number of plaintexts to recover    |

### 2.5 Harnesses

| Flag                 | Type  | Default | Description                                            |
| -------------------- | ----- | ------- | ------------------------------------------------------ |
| `--gen-harnesses`    | flag  | off     | Generate C fuzzing harness per high-confidence finding |
| `--harness-min-conf` | float | `0.8`   | Minimum confidence for a finding to get a harness      |

### 2.6 Delta analysis

| Flag        | Type | Default  | Description                                        |
| ----------- | ---- | -------- | -------------------------------------------------- |
| `--compare` | path | _(none)_ | Compare with a previous `analysis_*.json` baseline |

### 2.7 YARA

| Flag          | Type | Default         | Description          |
| ------------- | ---- | --------------- | -------------------- |
| `--gen-yara`  | flag | off             | Generate a YARA rule |
| `--yara-name` | str  | `rpda_<binary>` | Custom rule name     |

### 2.8 Ghidra export

| Flag       | Type | Default | Description                                        |
| ---------- | ---- | ------- | -------------------------------------------------- |
| `--ghidra` | flag | off     | Export bookmarks/comments as a Ghidra `.py` script |

### 2.9 ESIL emulation

| Flag              | Type            | Default  | Description                                         |
| ----------------- | --------------- | -------- | --------------------------------------------------- |
| `--emulate`       | addr            | _(none)_ | Emulate function at this address                    |
| `--emulate-arg`   | `REG=VAL`       | _(none)_ | Set a register before emulation. Repeatable         |
| `--emulate-mem`   | `ADDR=DATA`     | _(none)_ | Write bytes to memory before emulation. Repeatable  |
| `--emulate-dump`  | `REG` or `ADDR` | _(none)_ | Dump 64 bytes from register/address after emulation |
| `--emulate-steps` | int             | `2000`   | Maximum ESIL steps                                  |

### 2.10 Batch mode

| Flag      | Type | Default | Description                                           |
| --------- | ---- | ------- | ----------------------------------------------------- |
| `--batch` | flag | off     | Analyze every regular file in `binary_path` directory |

### 2.11 LLM verification

| Flag                  | Type | Default                    | Description                                        |
| --------------------- | ---- | -------------------------- | -------------------------------------------------- |
| `-L`, `--llm`, `--L`  | flag | off                        | Enable LLM verification (requires `llm_verify.py`) |
| `--llm-top`           | int  | `10`                       | Send top-N findings to the LLM                     |
| `--llm-max-lines`     | int  | `300`                      | Maximum pseudocode lines per call                  |
| `--llm-model`         | str  | `qwen3-colibri`            | Model name                                         |
| `--llm-url`           | url  | `http://127.0.0.1:8000/v1` | Base URL                                           |
| `--llm-api-key`       | str  | _(empty)_                  | API key (empty = no Authorization header)          |
| `--llm-timeout`       | int  | `600`                      | Per-call timeout in seconds                        |
| `--llm-no-tools`      | flag | off                        | Disable tool calling                               |
| `--llm-tool-rounds`   | int  | `3`                        | Max tool-call rounds per finding                   |
| `-V`, `--llm-verbose` | flag | off                        | Show LLM reasoning, tool calls, results, raw JSON  |
| `--llm-stream`        | flag | off                        | Stream tokens in real time (SSE)                   |
| `--llm-audit`         | flag | off                        | Second pass to find _other_ vulnerabilities        |
| `--llm-audit-only`    | flag | off                        | Only audit (skip verification)                     |

### 2.12 Environment variables

All `--llm-*` flags accept env-var fallbacks. Flags always win.

| Variable             | Default                    | Equivalent flag   |
| -------------------- | -------------------------- | ----------------- |
| `RPDA_LLM_URL`       | `http://127.0.0.1:8000/v1` | `--llm-url`       |
| `RPDA_LLM_API_KEY`   | _(empty)_                  | `--llm-api-key`   |
| `RPDA_LLM_MODEL`     | `qwen3-colibri`            | `--llm-model`     |
| `RPDA_LLM_TIMEOUT`   | `600`                      | `--llm-timeout`   |
| `RPDA_LLM_TOP`       | `10`                       | `--llm-top`       |
| `RPDA_LLM_MAX_LINES` | `300`                      | `--llm-max-lines` |
| Example:             |

```bash
export RPDA_LLM_URL=http://127.0.0.1:8000/v1
export RPDA_LLM_MODEL=qwen3-colibri
export RPDA_LLM_API_KEY=any-key
# these two are equivalent now:
python rpda.py -L /bin/suspicious
python rpda.py --llm --llm-url "$RPDA_LLM_URL" --llm-model "$RPDA_LLM_MODEL" /bin/suspicious
```

---

## 3. Custom rules and playbooks

RPDA reads user-defined detection rules and behavioral playbooks from any
directory you pass with `--rules`.

### 3.1 File formats

Accepted: `*.yaml`, `*.yml`, `*.json`.
If the filename is `playbooks.yaml`, `playbooks.yml`, or `playbooks.json`,
the file is treated as a playbook file. All other files are treated as
rule files.
YAML requires `pyyaml`. JSON always works.

### 3.2 Rule schema

```yaml
# rules/custom.yaml
rules:
  - name: kubernetes_token_leak
    pattern: "eyJhbGciOiJSUzI1NiIs"
    type: HARD_CREDENTIALS
    description: "Kubernetes service account token found in binary"
    remediation: "Rotate the token; never hardcode it in the binary"
  - name: dangerous_dlopen
    pattern: "\\bdlopen\\s*\\("
    type: CODE_EXECUTION
    description: "dlopen of dynamic library"
    remediation: "Verify path is not controllable by attacker"
```

Fields:

| Field                                                                  | Required | Description                                                     |
| ---------------------------------------------------------------------- | -------- | --------------------------------------------------------------- |
| `name`                                                                 | yes      | Unique identifier (used as the key in `vulnerability_patterns`) |
| `pattern`                                                              | yes      | Regular expression (Python `re`)                                |
| `type`                                                                 | yes      | One of the `VulnerabilityType` enum values (see below)          |
| `description`                                                          | yes      | Human-readable one-liner shown in reports                       |
| `remediation`                                                          | yes      | Suggested fix shown in reports                                  |
| Rules with invalid regex or missing required fields are skipped with a |
| warning in `reverse_analysis.log`.                                     |

### 3.3 Valid `type` values

Case-sensitive. Use the enum name, not the display string:

```
BUFFER_OVERFLOW         FORMAT_STRING         INTEGER_OVERFLOW
MEMORY_LEAK             CODE_EXECUTION        INJECTION
UNINITIALIZED_VAR       NULL_POINTER          PATH_TRAVERSAL
COMMAND_INJECTION       XSS                   SQL_INJECTION
WEAK_CRYPTO             HARD_CREDENTIALS      MISCONFIGURATION
USE_AFTER_FREE          DOUBLE_FREE           SHELLCODE
UNKNOWN
```

### 3.4 Playbook schema

Playbooks are behavioral family hypotheses. They augment the eight
built-in ones (RAT, Ransomware, Dropper, Loader, Stealer, Coinminer,
Backdoor, Rootkit) — they never replace them.

```yaml
# rules/playbooks.yaml
playbooks:
  - name: my_rat_variant
    category: RAT
    description: "Variant RAT observed in campaign X"
    requires_any: [network, persistence]
    boosts:
      - { category: injection, weight: 0.15 }
      - { category: mutex, weight: 0.10 }
    min_signals: 2
```

Fields:

| Field          | Required       | Description                                                                           |
| -------------- | -------------- | ------------------------------------------------------------------------------------- |
| `name`         | yes            | Identifier                                                                            |
| `category`     | yes            | Display name (`RAT`, `Ransomware`, etc.)                                              |
| `description`  | yes            | One-liner                                                                             |
| `requires_any` | yes            | List of signal names — at least `min_signals` of them must be present                 |
| `boosts`       | no             | List of `{category, weight}` pairs; each present category adds `weight` to confidence |
| `min_signals`  | no (default 1) | How many of `requires_any` must be present                                            |

### 3.5 Valid signal names

Signals are extracted from the threat analysis by `_extract_signals_from_threat`:

| Signal                                                               | Triggered by                                                |
| -------------------------------------------------------------------- | ----------------------------------------------------------- |
| `persistence`                                                        | At least one persistence indicator                          |
| `anti_debug`                                                         | At least one anti-debug / anti-VM indicator                 |
| `injection`                                                          | At least one process-injection API cross-referenced to code |
| `shellcode`                                                          | At least one shellcode pattern or RWX+high-entropy section  |
| `crypto`                                                             | At least one crypto constant / string                       |
| `packing`                                                            | Binary detected as packed                                   |
| `overlay`                                                            | Non-trivial overlay present                                 |
| `anomalous_sections`                                                 | Suspicious section name or W+X permissions                  |
| `entrypoint_anomaly`                                                 | Entry point in anomalous section                            |
| `network`                                                            | URLs, IPs, or domains found                                 |
| `registry`                                                           | Registry paths found                                        |
| `file_io`                                                            | File paths found                                            |
| `mutex`                                                              | Mutex names found                                           |
| Playbooks are evaluated only when `--no-threat` is **not** set (they |
| require the threat analysis).                                        |

### 3.6 Testing a rule

```bash
python rpda.py --rules ./test_rules /bin/ls -o /tmp/test_rule
```

Check `reverse_analysis.log` for:

```
Loaded N custom rules from ./test_rules
Loaded M custom playbooks from playbooks.yaml
```

And check `analysis_*.json` for your custom rule's `function_name` +
`type`.
---

## 4. Workflows

### 4.1 Quick triage of an unknown binary

Goal: decide in under 5 minutes whether the binary is worth deeper analysis.

```bash
python rpda.py /tmp/unknown.exe -o ./out
less ./out/resume.txt
```

Look at the first ~20 lines (verdict + family + MITRE + IOCs). If verdict
is `NORMAL` and no family matches, the binary is probably benign (or
heavily packed — check `Packer`).

### 4.2 Deeper triage with LLM

When the static verdict is `SUSPICIOUS` or higher, ask the LLM:

```bash
python rpda.py -L -V --llm-audit /tmp/unknown.exe -o ./out
less ./out/resume_verified.txt
```

`-V` shows the model's reasoning and tool calls in real time. `--llm-audit`
adds a second pass asking for findings the static engine missed.
If your LLM is slow, drop `--llm-top` and `--llm-max-lines`:

```bash
python rpda.py -L --llm-top 5 --llm-max-lines 150 /tmp/unknown.exe -o ./out
```

### 4.3 Malware sample with packing

If `resume.txt` reports `Packer: upx`:

```bash
upx -d /tmp/sample.exe -o /tmp/sample.unpacked
python rpda.py --gen-yara /tmp/sample.unpacked -o ./out_unpacked
```

Analysis of the unpacked binary is far more informative.

### 4.4 Generate YARA + harnesses

```bash
python rpda.py --gen-yara --gen-harnesses --harness-min-conf 0.9 \
  /tmp/suspicious.exe -o ./out
```

YARA is written to `out/<binary>.yar` (review before deployment).
Harnesses are written to `out/harnesses/*.c` (compile with
`gcc -fsanitize=address` and fuzz with `afl-fuzz`).

### 4.5 Post-patch audit (delta)

You have a baseline JSON from before the patch, and want to know what
changed:

```bash
python rpda.py --compare ./out/analysis_20240101_120000.json \
  /path/to/patched_binary -o ./out_patched
```

Read the "DELTA ANALYSIS" section printed to stdout:

```
New       : 2
Fixed     : 5
Unchanged : 12
```

`Fixed` are findings the patch likely addressed. `New` are regressions.
`Unchanged` are still-present issues.

### 4.6 Analyze a whole directory

```bash
python rpda.py --batch ./samples -o ./batch_out --rules ./rules
```

Consolidated output:

- `batch_out/batch_summary.json` — machine-readable
- `batch_out/batch_summary.md` — human-readable table with verdicts,
  families, IOC counts, decrypted-string counts
- `batch_out/<sample>/` — per-sample artifacts (same as single-file mode)
  The `batch_summary.md` includes a "Family clusters" section grouping
  samples that share mutexes — quick way to spot campaign samples.
  For parallel analysis across samples, use `xargs`:

```bash
ls ./samples | xargs -P 4 -I {} \
  python rpda.py ./samples/{} -o ./batch_out/{}
```

(Do **not** parallelize inside RPDA: `r2pipe` is not thread-safe.)

### 4.7 Emulate a suspected decryptor

You have a function `sub_401234` that looks like it decrypts strings, and
a ciphertext at `0x10000`:

```bash
python rpda.py --emulate 0x401234 \
  --emulate-arg rdi=0x10000 \
  --emulate-mem 0x10000=Uryyb \
  --emulate-dump rdi \
  --emulate-steps 500 \
  /tmp/sample.exe -o ./out
```

After emulation, RPDA prints registers of interest and a 64-byte dump
from `rdi`. This is how auto-decrypt gets its results, and is useful to
manually verify a decryptor when auto-decrypt fails.

### 4.8 Export to Ghidra

```bash
python rpda.py --ghidra /tmp/sample.exe -o ./out
```

Then in Ghidra:

1. Import and auto-analyze the binary (or open an existing project).
2. **Window → Script Manager → Run Script**.
3. Select `out/<binary>_ghidra.py`.
   Bookmarks appear under categories `rpda_<vuln_type>`; plate comments are
   written on function entry addresses. Findings with confidence < 0.5 are
   skipped to avoid noise.

### 4.9 Combined everything

```bash
python rpda.py \
  -L -V --llm-stream --llm-audit \
  --gen-yara --gen-harnesses --ghidra \
  --rules ./rules \
  /tmp/sample.exe -o ./out
```

This runs:

1. Static analysis + threat classification + playbooks + auto-decrypt
2. LLM verify + audit
3. YARA rule generation
4. Harness generation
5. Ghidra script export
   Total time depends heavily on the LLM speed. On a local int4 model at
   ~10 tok/s, expect several minutes per finding.

---

## 5. LLM workflow tips

- **Model choice**: a code-capable model (Qwen3-Coder, DeepSeek-Coder,
  etc.) works much better than a general-purpose chat model.
- **`--llm-max-lines 300`** is a good default. Lower for slow models,
  higher if you have a big context window and want more pseudocode.
- **`--llm-audit`** doubles the cost but is where the LLM adds the most
  value: it's how you catch findings that the static engine missed.
- **`--llm-no-tools`** if your model doesn't support `tool_calls`.
  Verification still works, just with less context.
- **`--llm-stream`** makes the LLM feel responsive; otherwise you wait in
  silence for several minutes per finding.
- **Cache is automatic**: `verified_cache.json` in the output directory.
  Re-running on the same binary with the same settings is fast.
- **Never use a cloud LLM** for malware analysis. RPDA is designed for
  local endpoints; the data (decompiled code, strings, IOCs) is exactly
  what you don't want leaving your machine.

---

## 6. Exit codes

| Code                                            | Meaning                                                   |
| ----------------------------------------------- | --------------------------------------------------------- |
| 0                                               | Success                                                   |
| 1                                               | Invalid arguments, missing binary, or unrecoverable error |
| Parse stdout for `Error:` lines when scripting. |

---

## 7. Recommended workflow, end to end

```bash
# 1. First pass — static only, fast
python rpda.py /tmp/sample.exe -o ./out
# 2. Read resume.txt
less ./out/resume.txt
# 3. Based on verdict / family:
#    - NORMAL               → done, or run batch to confirm on more samples
#    - SUSPICIOUS           → run -L to get second opinion
#    - POSSIBLY_INFECTED    → unpack first (UPX?), then re-analyze
#    - LIKELY_MALWARE       → unpack, generate YARA, run -L --llm-audit
#    - PACKED_PROGRAM       → try upx -d, or run --emulate to inspect OEP
# 4. Generate artifacts if suspicious/malware
python rpda.py --gen-yara --gen-harnesses --ghidra /tmp/sample.exe -o ./out
# 5. For LLM confirmation
python rpda.py -L -V --llm-audit /tmp/sample.exe -o ./out
# 6. Share results
#    - resume.txt              for humans
#    - verified.json           for scripting / SIEM ingestion
#    - <binary>.yar            for detection deployment
```
