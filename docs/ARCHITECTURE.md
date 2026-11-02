# Architecture

How RPDA analyzes a binary, in enough detail to reason about false
positives, tune thresholds, or contribute code.
---

## 1. Pipeline overview

```
┌──────────────────────────────────────────────────────────────┐
│  rpda.py                                                     │
│                                                              │
│  Pass 0 — pre-analysis                                       │
│      ├─ connect to Radare2 (r2pipe or r2mini)                │
│      ├─ mitigations: iIj                                     │
│      ├─ call graph: agCj                                     │
│      ├─ reachability: BFS from main / _start / exports       │
│      └─ function list: aa; aflj                              │
│                                                              │
│  Pass 1 — per-function analysis                              │
│      ├─ decompile: pdg → pdd → pdc → pdf                     │
│      ├─ AST when possible: pdgj / pddj / pdcj                │
│      ├─ stack layout: afvj / afvd                            │
│      ├─ intraprocedural taint: sources → assignments → sinks │
│      ├─ sink detection (regex + AST)                         │
│      ├─ semantic sink analysis (buffer size vs args)         │
│      ├─ UAF / double-free (intraprocedural)                  │
│      └─ severity scoring (type + confidence + mitigations)   │
│                                                              │
│  Pass 2 — interprocedural taint (1 level)                    │
│      └─ propagate caller → callee param taint                │
│                                                              │
│  Pass 3 — re-scoring                                         │
│      ├─ reachability adjustment                              │
│      ├─ interproc taint adjustment                           │
│      └─ cross-decompiler agreement check                     │
│                                                              │
│  Pass 4 — threat classification                              │
│      ├─ packing (sections, entropy, entry point)             │
│      ├─ crypto constants + strings                           │
│      ├─ IOCs (URLs, IPs, domains, mutexes, registry, paths)  │
│      ├─ persistence / anti-debug / injection with xrefs      │
│      ├─ shellcode patterns                                   │
│      ├─ score + verdict                                      │
│      └─ playbook matching (families)                         │
│                                                              │
│  Pass 5 — auto-decrypt (optional)                            │
│      ├─ detect XOR-single-byte decryptors                    │
│      ├─ find encrypted string candidates                     │
│      └─ XOR + ESIL emulation → plaintext validation          │
│                                                              │
│  Output                                                      │
│      └─ analysis_*.json, analysis_*.txt, resume.txt          │
│                                                              │
│  Optional (off by default)                                   │
│      ├─ llm_verify.py (verify + audit passes)                │
│      ├─ YARA generation                                      │
│      ├─ fuzz harness generation                              │
│      ├─ Ghidra export                                        │
│      ├─ delta analysis                                       │
│      └─ batch mode                                           │
└──────────────────────────────────────────────────────────────┘
```

---

## 2. Radare2 integration

RPDA connects once at construction time (`_connect_to_radare2`).
Two backends:

- **`r2pipe`** (preferred) — the official Python package.
- **`r2mini.py`** — fallback bundled with RPDA. Implements Radare2's
  `-q0` pipe protocol directly using `subprocess` + `select`. No dependency
  on `pip install r2pipe`.
  Both backends expose `.cmd(str) -> str`. Everything else is
  backend-agnostic.
  Commands used (grouped by purpose):
  | Purpose                                                                    | Commands                                                     |
  | -------------------------------------------------------------------------- | ------------------------------------------------------------ |
  | Setup                                                                      | `aaaa` (analysis), `iIj`, `iAj`, `iEj`, `iSj`, `iej`, `izzj` |
  | Decompile                                                                  | `pdg`, `pdd`, `pdc`, `pdf`, `pdgj`, `pddj`, `pdcj`           |
  | Per-function                                                               | `afij`, `afvj`, `afvd`, `s <addr>`                           |
  | Call graph                                                                 | `agCj`, `axtj @ addr`, `axfj @ addr`                         |
  | Sections / info                                                            | `iSj`, `iEj`, `is~<name>`                                    |
  | Strings                                                                    | `izzj`, `p8 N @ addr`, `ps @ addr`, `/x <hex>`               |
  | ESIL                                                                       | `aei`, `aeim`, `aeip`, `aes N`, `dr`, `wx`                   |
  | All wrapped via `_execute_radare2_command`. Errors are logged and return   |
  | empty strings — callers treat empty as "unavailable" rather than crashing. |

---

## 3. Decompilation chain

`_decompiler_chain` is detected once at init (`Lc`):

- `pdg` — r2ghidra plugin (best quality)
- `pdd` — r2dec plugin (good quality)
- `pdc` — native pseudo-C (always available after `aaaa`)
- `pdf` — raw disassembly (always available)
  `_get_decompiled_code(addr)` tries each in order and returns the first
  non-trivial output. The decompiler name is stored in
  `FunctionAnalysis.decompiler_used` for transparency in reports.
  `_get_decompiled_ast(addr)` similarly tries `pdgj`, `pddj`, `pdcj` and
  returns `None` if none produce a usable AST.

### Cross-decompiler agreement

`_get_decompiler_calls(addr)` caches, per function, the set of function
names extracted by each available decompiler. When the same sink (e.g.
`strcpy`) is visible in ≥2 decompilers, confidence is reinforced. When it's
visible in only one, confidence is downgraded. This mitigates
decompiler-specific artifacts (e.g. a fake `strcpy` inserted by r2dec's
heuristics).
Applied in `_rescore_with_context`.
---

## 4. Function metrics and stack layout

- **`afij`** returns JSON with `cc` (cyclomatic complexity), `nbbs`
  (basic blocks), `size`, `name`.
- **`afvj`** returns stack variables with sizes and types; falls back to
  **`afvd`** (text) when JSON isn't available.
  Both are cached (`_layout_cache`, `_get_function_metrics` uses the
  per-function call). Stack layout is critical for semantic sink analysis:
  without it, the tool falls back to heuristics.

---

## 5. Taint analysis

### 5.1 Intraprocedural

Per function, in `_taint_analysis`:

1. **Sources**: lines containing `argv`, `getenv`, `recv`, `read`, etc.
   Every variable referenced on such a line is marked tainted, with a
   source string recorded for the report.
2. **Propagation**: a fixpoint over assignments. Each `lhs = rhs` where
   `rhs` mentions a tainted variable marks `lhs` as tainted.
3. **Sanitization**: any tainted variable passed to a sanitizer
   (`strncpy`, `snprintf`, `strlcpy`, `sizeof`, …) is added to the
   `sanitized` set.
   Result is a dict: `{tainted_vars, sources, sanitized, assignments}`.
   When a sink has tainted arguments:

- If the sanitized set covers all tainted arguments → confidence **−0.25**.
- Otherwise → confidence **+0.15** and a `taint_flow` string is
  attached to the finding.

### 5.2 Interprocedural (1 level)

In `_propagate_taint_interprocedural`:

1. For each callee, look up its callers via `_call_graph['reverse']`.
2. For each caller, if the caller has tainted locals and passes one of
   them as argument `pos` to the callee, record:
   `{callee_name: {pos: {from, arg, line, param}}}`.
   In `_rescore_with_context`, if a callee has a finding whose line mentions
   the tainted parameter, the finding gets:

- `+0.15` confidence
- `+1.0` severity
- a `[interproc] caller(line) passes 'arg' -> param 'param' -> callee`
  flow string appended
  This catches the classic "wrapper function" pattern where the source is
  in `main` and the sink is one call level down.
  **Why only 1 level?** Depth > 1 causes combinatorial blowup on large
  binaries and produces diminishing returns. In practice most wrapper bugs
  are exactly one level deep.

---

## 6. Sink detection

Three overlapping methods:

### 6.1 Regex over normalized lines

`_normalize_line` strips:

- `__builtin_` / `__isoc99_` prefixes
- `(*_func)` pointer-call form → `func`
- casts (`(char *)`, `(const void *)`)
- whitespace around parentheses and commas
  Then `re.search` over every pattern in `vulnerability_patterns` (defaults
  plus user rules).

### 6.2 AST call extraction

When an AST is available, `_extract_calls_from_ast` walks the tree looking
for `call`, `callee`, `op`, `fcn_name`, `func`, `target` keys. Matches are
fed through the same patterns. Findings from AST have `line_number = 0`
(AST doesn't carry line info reliably) but still count.

### 6.3 Direct call extraction

`_extract_calls_from_line` parses each decompiled line, matching
identifiers followed by balanced parentheses. Used both for sink
detection and for `dangerous_calls`.

### 6.4 Semantic sink analysis

`_analyze_sink_semantics` is invoked when a sink is recognized. It looks
up `SINK_SEMANTICS[sink_name]` and applies type-aware deltas:

| Sink                                                                      | Check                                  | Deltas                  |
| ------------------------------------------------------------------------- | -------------------------------------- | ----------------------- |
| `strcpy`, `strcat`                                                        | literal source fits destination        | −0.35                   |
|                                                                           | literal source **exceeds** destination | +0.25                   |
|                                                                           | tainted source in known buffer         | +0.10                   |
|                                                                           | sanitizer seen nearby                  | −0.20                   |
| `sprintf`, `snprintf`, `vsnprintf`                                        | non-literal format + `%n` in binary    | +0.30                   |
|                                                                           | `%n` in literal format                 | +0.40                   |
|                                                                           | pure-literal format (no specifiers)    | −0.70                   |
| `memcpy`, `memmove`                                                       | constant length ≤ buffer               | −0.35                   |
|                                                                           | constant length > buffer               | +0.35 (direct overflow) |
|                                                                           | variable length + buffer known         | +0.15                   |
| `system`, `popen`, `execve`                                               | literal command                        | −0.40                   |
|                                                                           | non-literal command                    | +0.15                   |
|                                                                           | tainted command                        | +0.15                   |
| `open`, `fopen`                                                           | literal path                           | −0.30                   |
|                                                                           | non-literal path                       | +0.10                   |
| `sqlite3_exec`                                                            | tainted SQL                            | +0.20                   |
| Deltas are additive but the final confidence is clamped to `[0.05, 1.0]`. |

---

## 7. Severity scoring

Each finding gets a `severity` (0–10) from `_compute_severity`:

```
base      = type_impact[vuln_type]
confidence_multiplier = 0.5 if conf < 0.5 else 0.75 if conf < 0.7 else 1.0
taint_bonus = +1.5 if taint_flow indicates NOT sanitized
mitigation_delta:
    BUFFER_OVERFLOW only:
        +1.0 if no stack canary
        +0.5 if not PIE
        -0.5 if Fortified
severity = clamp(base * confidence_multiplier + taint_bonus + mitigation_delta, 0, 10)
```

Type impacts (`base`):

```
BUFFER_OVERFLOW       7.0     COMMAND_INJECTION    8.5
FORMAT_STRING         7.5     SQL_INJECTION        7.0
INTEGER_OVERFLOW      5.0     PATH_TRAVERSAL       6.0
MEMORY_LEAK           3.0     HARD_CREDENTIALS     5.5
CODE_EXECUTION        8.0     USE_AFTER_FREE       7.5
INJECTION             7.5     DOUBLE_FREE          7.0
UNINITIALIZED_VAR     3.5     SHELLCODE            8.5
NULL_POINTER          4.0     UNKNOWN              3.0
```

---

## 8. Reachability

`_build_call_graph` uses `agCj` (JSON) to build forward/reverse edges.
`_compute_reachability` seeds from:

- Functions named `main`, `_start`, `start`, `WinMain`, `wmain`, `entry0`,
  `entry`, `init` (with optional `sym.`/`dbg.`/`imp.`/`fcn.`/`reloc.`
  prefix)
- The binary entry point from `iAj`
- All exports from `iEj`
  Then BFS from those seeds. Findings in unreachable functions get:
- confidence **−0.20**
- severity **−2.0**
- "function not reachable from entry points" note
  **Guard against empty graphs**: if `agCj` returns zero edges (r2 failed,
  or the binary is a static blob), RPDA assumes everything is reachable
  rather than marking everything unreachable. This is logged as a warning
  in `reverse_analysis.log`.
  **Guard against low coverage**: if BFS reaches < 20% of functions, a
  warning is logged. The reachability adjustment still applies (only to
  unreachable functions, which are the minority), but you'll know the
  graph looked suspicious.

---

## 9. Threat classification

`_classify_threat` runs all threat detectors and combines results into
a `ThreatReport`.

### 9.1 Packing

`_detect_packing`:

- Section names against signatures: `UPX`, `themida`, `.vmp*`, `aspack`,
  `.adata`, `.MPRESS`, `.enigma`, `.obsidium`, `.mew`, `petite`
- Per-section entropy: samples of 3×1KB from start / middle / end; entropy
  > 7.2 in non-data sections → packed
- W+X permissions → packed
- Entry point in high-entropy non-`.text` section → entrypoint anomaly

### 9.2 Crypto

`_detect_crypto_constants`:

- `CRYPTO_HEX_PATTERNS`: `/x <hex>` search over the whole binary for AES
  S-box, TEA delta, MD5/SHA256 IVs, CRC32 polynomial.
- `CRYPTO_STRING_PATTERNS`: `izzj` for ChaCha20, Salsa20, Base64 alphabets.

### 9.3 IOCs

`_extract_iocs` scans `izzj` output with regexes for URLs, IPs, domains,
emails, mutexes, registry paths, file paths, and hashes. Domains appearing
inside already-extracted URLs are skipped; a hardcoded FP_DOMAINS list
filters well-known test/standard domains.
Caps: 50 per category (20 for hashes).

### 9.4 Persistence / anti-debug / injection with xrefs

For each pattern in `PERSISTENCE_PATTERNS`, `ANTI_DEBUG_PATTERNS`, and
each API in `INJECTION_APIS`:

- Find string matches (`_find_string_matches`) or imported API
  (`_check_api_referenced_by`).
- If string: cross-reference with `axtj @ vaddr`; count as reachable if
  any referencing function is in `_reachable`.
- If API: cross-reference with `axtj @ <api_addr>`; count as reachable if
  any caller is in `_reachable`.
  Confidence per indicator:
- `high` — at least one **reachable** reference
- `medium` — at least one reference, none reachable
- `low` — imported/matched but no call site
  This is what separates "the string `IsDebuggerPresent` is present" from
  "`IsDebuggerPresent` is imported and called in `main`".

### 9.5 Shellcode

`_scan_shellcode`:

- `SHELLCODE_BYTE_PATTERNS`: `/x` search restricted to **executable
  sections only** (`_get_section_for_addr`).
- RWX sections with entropy > 6.5 are reported as shellcode carriers.
  Confidence:
- `high` — RWX section (typical shellcode buffer)
- `medium` — RX section only

### 9.6 Scoring

`_classify_threat` computes an additive 0–100 score:

| Contribution                                                                               | Points                         |
| ------------------------------------------------------------------------------------------ | ------------------------------ |
| Packed                                                                                     | +30                            |
| Entry-point anomaly                                                                        | +20                            |
| Crypto (per algo, cap 10)                                                                  | +5 × n                         |
| IOCs (per URL/IP/domain, cap 25)                                                           | +3 × n                         |
| Mutexes                                                                                    | +5                             |
| Persistence (weighted by confidence, cap 35)                                               | +15 / +8 / +3 per high/med/low |
| Anti-debug (cap 30)                                                                        | +15 / +8 / +3 per high/med/low |
| Injection (cap 35)                                                                         | +15 / +8 / +3 per high/med/low |
| Shellcode (per pattern + per high)                                                         | +8, +5 extra per high          |
| Crypto + network                                                                           | +15                            |
| Overlay > 1 KB                                                                             | +10                            |
| Anomalous sections                                                                         | +5 per (cap 15)                |
| Missing PIE, NX, canary                                                                    | +5                             |
| Then verdict from threshold (see [OUTPUT.md](OUTPUT.md#3-understanding-the-threat-score)). |
| `PACKED_PROGRAM` override: if packed and no malicious indicators                           |
| (persistence / injection / anti-debug / shellcode) and score < 41, the                     |
| verdict becomes `PACKED_PROGRAM` instead of `SUSPICIOUS`. This is                          |
| deliberate — installers like NSIS/Inno are UPX-packed but benign.                          |

---

## 10. Playbooks

`_match_playbooks` receives the threat as a dict and:

1. `_extract_signals_from_threat` maps it into a flat signal set
   (`persistence`, `crypto`, `network`, etc.).
2. For each playbook, count matched `requires_any` signals.
3. If `matched >= min_signals`, base = `min(0.55 + 0.15 × matched, 0.85)`.
4. For each `boosts` entry whose category is present, add the weight.
5. Final confidence clamped to 0.95.
6. Sort all matches by confidence.
   The top match appears in the resume as "Likely family". Only `--no-playbooks`
   disables this.

---

## 11. Auto-decrypt

`_auto_decrypt_strings`:

1. `_detect_xor_decryptors`: for each function, decompile and look for
   `for`/`while` plus a `^= 0xNN` or `^ 0xNN` where the constant is
   in `[1, 255]`. If exactly one such key is found, the function is a
   candidate decryptor.
2. `_find_encrypted_string_candidates`: parse `izzj`, keep strings with:
   - length 8–200
   - printable ratio < 0.7
   - entropy 4.0–7.5
3. `_try_xor_decrypt`: brute-force the single-byte key against each
   candidate, validate with `_looks_like_plaintext` (≥85% printable,
   contains ≥3 consecutive letters).
4. Optional ESIL: for up to 3 decryptors × 5 candidates, call
   `_emulate_function` with `rdi = candidate_addr` and preloaded ciphertext.
   If the memory dump after emulation validates as plaintext, accept it
   with confidence 0.65.
   Recovered strings are added to `analysis_results['decrypted_strings']`
   and surface in resume, YARA (`$decrypted_*`), and report.
   **Why XOR only?** AES/RC4 require runtime key material that's usually
   derived from environment or decrypted elsewhere. Auto-decrypt of those
   would need an actual solver; for now, detect them as crypto and let the
   analyst use `--emulate` manually.

---

## 12. Where things live in the code

For contributors, quick map:

| Concern                   | Function(s)                                                                                                                                              |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Radare2 connection        | `_check_radare2`, `_connect_to_radare2`, `_execute_radare2_command`                                                                                      |
| Decompilation             | `_detect_available_decompilers`, `_get_decompiled_code`, `_get_decompiled_ast`, `_get_decompiled_code_and_ast`                                           |
| Stack layout              | `_get_stack_layout`                                                                                                                                      |
| Metrics                   | `_get_function_metrics`                                                                                                                                  |
| Taint                     | `_taint_analysis`, `_apply_taint_to_confidence`, `_propagate_taint_interprocedural`                                                                      |
| Sink detection            | `_detect_vulnerabilities_in_code`, `_analyze_sink_semantics`, `_check_complexity_and_security_issues`, `_detect_memory_safety`                           |
| Severity                  | `_compute_severity`                                                                                                                                      |
| Call graph / reachability | `_build_call_graph`, `_compute_reachability`                                                                                                             |
| Re-scoring                | `_rescore_with_context`                                                                                                                                  |
| Threat                    | `_detect_packing`, `_detect_crypto_constants`, `_extract_iocs`, `_scan_shellcode`, `_classify_threat`, `_check_api_referenced_by`, `_check_refs_to_addr` |
| Playbooks                 | `_match_playbooks`, `_extract_signals_from_threat`                                                                                                       |
| Auto-decrypt              | `_detect_xor_decryptors`, `_find_encrypted_string_candidates`, `_try_xor_decrypt`, `_auto_decrypt_strings`                                               |
| ESIL                      | `_emulate_function`                                                                                                                                      |
| Rules                     | `_load_external_rules`, `_load_external_playbooks`, `_add_custom_rule`                                                                                   |
| YARA                      | `_generate_yara_rule`                                                                                                                                    |
| Harnesses                 | `_generate_fuzz_harnesses`, `_extract_function_signature`                                                                                                |
| Ghidra                    | `_export_ghidra_script`                                                                                                                                  |
| Delta                     | `_finding_identity`, `compare_analyses`                                                                                                                  |
| Resume                    | `generate_resume_file`                                                                                                                                   |
| Report                    | `generate_detailed_report`                                                                                                                               |
| Persistence               | `save_analysis_results`                                                                                                                                  |
| Batch                     | `run_batch_mode`                                                                                                                                         |
| Entry point               | `main`                                                                                                                                                   |
