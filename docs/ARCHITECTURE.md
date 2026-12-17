# Architecture

How RPDA analyzes a binary, in enough detail to reason about false positives, tune thresholds, or contribute code.

---

## 1. Pipeline overview

```text
┌────────────────────────────────────────────────────────────────┐
│  rpda.py                                                       │
│                                                                │
│  Pass 0 — pre-analysis                                         │
│    ├─ connect to Radare2 (r2pipe or r2mini)                    │
│    ├─ profile detection (language + framework)                 │
│    ├─ mitigations: iIj                                         │
│    ├─ RE context (PE parser: toolchain, resources, hashes)     │
│    ├─ call graph: agCj → callrefs → pdfj                       │
│    ├─ reachability: BFS from entry0                            │
│    ├─ paths-to-entry: BFS from PE entry                        │
│    └─ function list: aa; aflj                                  │
│                                                                │
│  Pass 1 — per-function analysis                                │
│    ├─ decompile: pdg → pdd → pdc → pdf                         │
│    ├─ AST when possible: pdgj / pddj / pdcj                    │
│    ├─ stack layout: afvj / afvd                                │
│    ├─ intraprocedural taint                                    │
│    ├─ sink detection (regex + AST)                             │
│    ├─ semantic call classification (per language/fw)           │
│    ├─ semantic sink analysis (buffer size vs args)             │
│    ├─ UAF / double-free                                        │
│    └─ severity scoring                                         │
│                                                                │
│  Pass 2 — interprocedural taint (up to 3 levels)               │
│    └─ caller → callee param chains, decay per hop              │
│                                                                │
│  Pass 3 — re-scoring                                           │
│    ├─ reachability adjustment                                  │
│    ├─ interproc taint adjustment (with chain)                  │
│    ├─ cross-decompiler agreement check                         │
│    └─ benign capacity suppression (FILE_IO, SERIAL_IO, …)      │
│                                                                │
│  Pass 4 — threat classification                                │
│    ├─ packing (sections, entropy, entry point)                 │
│    ├─ crypto constants + strings                               │
│    ├─ IOCs (URLs, IPs, domains, mutexes, registry, paths)      │
│    ├─ persistence / anti-debug / injection with xrefs          │
│    ├─ shellcode patterns (context-validated)                   │
│    ├─ signatures DB (families + behavioral patterns)           │
│    ├─ score + verdict + evidence_support                       │
│    └─ playbook matching                                        │
│                                                                │
│  Pass 5 — auto-decrypt (optional)                              │
│                                                                │
│  Pass 6 — attack chain narrative                               │
│    └─ kill-chain ordered from flat signals                     │
│                                                                │
│  Pass 7 — function interest ranking                            │
│    └─ START HERE list for analyst                              │
│                                                                │
│  Embedded script analysis (always, cheap)                      │
│    └─ AutoIt compiled scripts: extract + static behaviours     │
│                                                                │
│  Optional dynamic verification (--dynamic-verify)              │
│    ├─ ELF: Valgrind in sandbox                                 │
│    ├─ PE: Speakeasy emulation (+ deep pass after early stops)  │
│    ├─ PE: sandboxed Wine real run (--dynamic-wine), optionally │
│    │      interactive (--dynamic-wine-gui)                     │
│    └─ cross-reference table: static x script x emu x wine      │
│       runtime evidence (static score untouched)                │
│                                                                │
│  Output                                                        │
│    ├─ /analysis-N.json / .txt                                  │
│    ├─ /resume-N.txt                                            │
│    ├─ SQLite DB (~/.rpda/db.sqlite)                            │
│    └─ annotations.json (~/.rpda/)                              │
│                                                                │
│  Interactive (optional)                                        │
│    ├─ --tui    (Textual, panes + modals + editor)              │
│    └─ --explain  (step-by-step verdict reasoning)              │
│                                                                │
│  Optional (off by default)                                     │
│    ├─ llm_verify.py (verify + audit)                           │
│    ├─ YARA, harnesses, Ghidra export                           │
│    ├─ delta analysis, batch mode                               │
│    └─ annotations export (txt/c/r2/ghidra)                     │
└────────────────────────────────────────────────────────────────┘
```

### 1.1 Coverage, evidence provenance, and program identity

The analysis result includes `analysis_quality` so a missing finding or weak
classification can be interpreted against the amount of analysis actually
performed:

- `functions` reports discovered, selected, attempted, analyzed, failed, and
  omitted-by-limit counts. The current per-run function cap is also recorded.
- `call_graph` reports edge counts by evidence source, the fraction of selected
  functions that occur as an edge endpoint, the builder strategy and its
  fallback limits, plus up to 1,000 edge records with caller, callee, source,
  and a qualitative confidence score.
- `reachability` says whether the result came from a managed or native
  call-graph traversal, or whether RPDA had to conservatively treat all
  functions as reachable. A fallback reason is included when applicable.
- `entrypoint_resolution` records the selected startup-chain method, its
  qualitative confidence, whether the discovered call graph reaches the
  selected address, and whether the target was identified by a recognized
  symbol. A graph path to a heuristic candidate does not prove that the
  candidate is `main`/`WinMain`; heuristic targets are explicitly labeled
  unconfirmed and low-confidence in the report.

Call-edge sources currently include Radare2 `agCj`, `aflj` call references,
`pdfj` call instructions, managed CIL call tokens, and decompiled-name matches.
These confidence values are ranking hints, **not calibrated probabilities**.
In particular, a decompiled-name match is weaker evidence than a call target
decoded from an instruction.

`re_context.program_identity` describes facts available without executing the
sample: PE kind (DLL, GUI/console/native executable), architecture, subsystem,
imported APIs grouped into capability families, selected behavior hints, and
resource types or embedded PE/ELF/ZIP payloads. Entrypoints also carry their
source and supporting evidence (PE header, CLR metadata, recognized symbol,
TLS directory, or export table).

Imported APIs indicate capabilities the binary may use; they do not prove that
the corresponding code path executes. Likewise, role hints such as
`network_client_candidate` are suggestions based on imports, not a definitive
description of the product. Reports and the TUI label these as static evidence
and preserve the supporting API names. The current PE parser does not yet
validate Authenticode trust: it reads the signer (subject, issuer, validity, timestamp) and checks that the digest
signed inside the signature still matches the file (`src/authenticode.py`, see 10.9), but it does not verify the
signature itself, the certificate chain or revocation. It also extracts the version-resource metadata (product,
company, description, versions) when present.

To inspect these values in an analysis JSON, look at:

```text
analysis_quality.functions
analysis_quality.call_graph.edge_sources
analysis_quality.call_graph.edge_evidence
analysis_quality.reachability
analysis_quality.entrypoint_resolution
re_context.program_identity
re_context.entrypoints[].evidence
```

---

## 2. Radare2 integration

RPDA connects once at construction time (`_connect_to_radare2`). Two backends:

- **`r2pipe`** (preferred) — official Python package.
- **`r2mini.py`** — fallback bundled with RPDA. Implements Radare2's `-q0` pipe protocol directly using `subprocess` + `select`. No dependency on `pip install r2pipe`.

Both backends expose `.cmd(str) -> str`. Everything else is backend-agnostic.

Commands used (grouped by purpose):

| Purpose | Commands |
| :--- | :--- |
| Setup | `aaaa`, `iIj`, `iej`, `iEj`, `iSj`, `izzj` |
| Decompile | `pdg`, `pdd`, `pdc`, `pdf`, `pdgj`, `pddj`, `pdcj` |
| Per-function | `afij`, `afvj`, `afvd`, `s <addr>` |
| Call graph | `agCj`, `pdfj`, `axtj @ addr` |
| Sections/info | `iSj`, `iEj`, `is~<name>` |
| Strings | `izzj`, `p8 N @ addr`, `ps @ addr`, `/x <hex>` |
| ESIL | `aei`, `aeim`, `aeip`, `aes N`, `dr`, `wx` |

All wrapped via `_execute_radare2_command`. Errors are logged and return empty strings — callers treat empty as "unavailable" rather than crashing.

**Caches** (added for performance):

- `_sections_cache` — `iSj` cached once per session
- `_decompiler_calls_cache` — per-function call sets cached
- `_api_ref_cache` — injected API xref lookups cached
- `_layout_cache` — stack layouts cached

---

## 3. Profile detection (language + framework)

`_detect_language_and_framework()` runs **before** any vulnerability scan. It reads `iIj`, scans `izzj` strings (capped at 8000 to avoid blowup on large binaries), and classifies:

| Signal | Detection |
| :--- | :--- |
| `.NET` (high confidence) | `arch=cil` OR `BSJB`/`mscorlib`/`System.*` |
| `.NET` firmware tool | `.NET` + `System.IO.Ports` / `SerialPort` |
| `Go` | `Go build ID` OR `runtime.gopanic` |
| `Rust` | `rustc` OR `core::panicking` |
| `NSIS` installer | `Nullsoft`/`NSIS`/`Inno Setup` markers |
| `C`/`C++` (default) | Everything else |

Result is stored in `analysis_results['profile']`:

```json
{
  "language": "dotnet",
  "framework": "dotnet_serial_io",
  "confidence": "high",
  "indicators": ["bintype=pe", "os=windows", "arch=cil", "SerialPort"]
}
```

This profile drives:

- `dangerous_calls` merging (`DANGEROUS_CALLS_GENERIC + DANGEROUS_CALLS_BY_LANG[lang]`)
- `_classify_call` semantic deltas
- `_scan_shellcode` noise filtering
- `_detect_overlay` fallback for installers
- `_classify_threat` score gates
- Playbook `when_absent` / `profile_installer`

---

## 4. Decompilation chain

`_decompiler_chain` is detected once at init (`LD`):

- `pdg` — r2ghidra plugin (best quality)
- `pdd` — r2dec plugin (good quality)
- `pdc` — native pseudo-C (always available after `aaaa`)
- `pdf` — raw disassembly (always available)

`_get_decompiled_code(addr)` tries each in order and returns the first non-trivial output. The decompiler name is stored in `FunctionAnalysis.decompiler_used`.

`_get_decompiled_ast(addr)` tries `pdgj`, `pddj`, `pdcj` and returns `None` if none produce a usable AST.

### Cross-decompiler agreement

`_get_decompiler_calls(addr)` caches, per function, the set of function names extracted by each available decompiler. When the same sink is visible in ≥2 decompilers, confidence is reinforced; when visible in only one, confidence is downgraded.

---

## 5. Function metrics and stack layout

- `afij` returns JSON with `cc`, `nbbs`, `size`, `name`.
- `afvj` returns stack variables with sizes/types; falls back to `afvd` (text) when JSON isn't available. Cached in `_layout_cache`.

---

## 6. Taint analysis

### 6.1 Intraprocedural

Per function, in `_taint_analysis`:

1. **Sources**: lines containing `argv`, `getenv`, `recv`, `read`, etc. Every identifier on such a line is marked tainted.
2. **Propagation**: fixpoint over assignments.
3. **Sanitization**: any tainted variable passed to a sanitizer (`strncpy`, `snprintf`, `strlcpy`, `sizeof`, …) is added to `sanitized`.

Result: `{tainted_vars, sources, sanitized, assignments}`.

When a sink has tainted arguments:

- If all tainted arguments are sanitized → confidence `−0.25`.
- Otherwise → confidence `+0.15` and a `taint_flow` string attached.

### 6.2 Interprocedural (up to 3 levels)

In `_propagate_taint_interprocedural(analyzed_functions, max_depth=3)`:

1. Seeds frontier with each function that has its own tainted vars.
2. BFS: for each call site, if a tainted arg flows into a callee param, the callee's param becomes tainted at the next level.
3. Decay per level (`DECAY = {1: 0.85, 2: 0.75, 3: 0.65}`).
4. Detects cycles via `visited_best` (prefers shorter path).

Result: `{callee_name: {pos: {from, arg, line, param, level, decay, chain}}}`.

In `_rescore_with_context`, findings in a callee whose line mentions a tainted parameter get:

- Confidence boost `decay * 0.15`
- Severity boost `decay * 1.0`
- `[interproc L<n>] A(L5) -> B.p1 -> C.p2 -> D uses 'p2'` flow string

Depth 1–2 covers the vast majority of wrapper bugs. Depth 3 is where chains like `main → read → decrypt → exec` start showing up.

---

## 7. Sink detection

Three overlapping methods + a semantic gate:

### 7.1 Regex over normalized lines

`_normalize_line` strips `__builtin_`/`__isoc99_` prefixes, pointer-call forms, casts, and whitespace. Then `re.search` over every pattern in `vulnerability_patterns`.

### 7.2 AST call extraction

`_extract_calls_from_ast` walks the tree looking for `call`/`callee`/`op` keys. Matches are fed through the same patterns.

### 7.3 Direct call extraction

`_extract_calls_from_line` parses each decompiled line, matching identifiers followed by balanced parens.

### 7.4 Semantic classification (`_classify_call`)

Before a sink match becomes a finding, `_classify_call(call_name, line)` returns `(category, delta)` where `category` is one of:

| Category | Effect on finding |
| :--- | :--- |
| `SHELL_EXEC` | Contributes (delta `+0.10`) |
| `MEMORY_UNSAFE` | Contributes (delta `+0.10`) |
| `PROCESS_EXEC` | Contributes (delta `+0.15`) |
| `DYNAMIC_LOAD` | Contributes (delta `+0.20–0.25`) |
| `FILE_IO` | Suppressed (`BENIGN_CALL_CATEGORIES`) |
| `SERIAL_IO` | Suppressed |
| `MEMORY_ALLOC` | Suppressed |
| `NETWORK_IO` | Suppressed |
| `CONSOLE_IO` | Suppressed |
| `None` | Treated normally |

Classification is language- and framework-aware:

- `.NET` + `serialport` on the line + `Open`/`Write`/`Read` → `SERIAL_IO`
- `.NET` + `File.`/`StreamReader.`/`StreamWriter.` → `FILE_IO`
- `.NET` + `Console.` → `CONSOLE_IO`
- `C/C++` + `malloc`/`free`/`realloc` → `MEMORY_ALLOC`
- Windows APIs (`CreateFileW`, `RegOpenKeyExW`, …) are normalized to their C equivalents before classification.

When a sink is suppressed, `_note_suppression()` logs it, and `suppressed_findings` in stats is incremented. The report shows a `SUPPRESSED FINDINGS` section explaining what was filtered.

### 7.5 Semantic sink analysis

`_analyze_sink_semantics` looks up `SINK_SEMANTICS[sink_name]` and applies type-aware deltas:

| Sink | Check | Delta |
| :--- | :--- | :--- |
| `strcpy`, `strcat` | literal fits destination | `−0.35` |
| `strcpy`, `strcat` | literal exceeds destination | `+0.25` |
| `strcpy`, `strcat` | tainted in known buffer | `+0.10` |
| `sprintf`, `snprintf` | non-literal format + `%n` | `+0.30` |
| `sprintf`, `snprintf` | `%n` in literal format | `+0.40` |
| `sprintf`, `snprintf` | pure-literal format | `−0.70` |
| `memcpy`, `memmove` | constant ≤ buffer | `−0.35` |
| `memcpy`, `memmove` | constant > buffer | `+0.35` (direct overflow) |
| `memcpy`, `memmove` | variable length | `+0.15` |
| `system`, `popen`, `execve` | literal command | `−0.40` |
| `system`, `popen`, `execve` | non-literal | `+0.15` |
| `system`, `popen`, `execve` | tainted | `+0.15` |
| `open`, `fopen` | literal path | `−0.30` |
| `open`, `fopen` | non-literal | `+0.10` |
| `sqlite3_exec` | tainted SQL | `+0.20` |

Final confidence clamped to `[0.05, 1.0]`.

Decompiler comments are masked before sink, taint, and memory-safety analysis
while line positions are preserved. In particular, pseudo-calls rendered in
comments are not treated as calls. A `memcpy` call by itself is not evidence
of an overflow: absent a destination-bound comparison that demonstrates the
copy exceeds the buffer, it remains a low-confidence candidate with an
explicit limitation note. Unresolved decompiler operands are capped at very
low confidence. Likewise, an execution API is not labeled as code execution
vulnerability merely because it appears in the function; the current static
analysis must establish a relevant command execution category and reports
missing tainted flow as low confidence.

For PE files, architecture in the selected profile comes from the COFF
machine field. A conflicting Radare2 architecture hint is retained as a
reported conflict, but does not override the PE result.

---

## 8. Severity scoring

Each finding gets a severity (0–10) from `_compute_severity`:

```python
base                  = type_impact[vuln_type]
confidence_multiplier = 0.5 if conf < 0.5 else 0.75 if conf < 0.7 else 1.0
taint_bonus           = +1.5 if taint_flow indicates NOT sanitized
mitigation_delta:
    BUFFER_OVERFLOW only:
        +1.0 if no stack canary
        +0.5 if not PIE
        -0.5 if Fortified
severity = clamp(base * confidence_multiplier + taint_bonus + mitigation_delta, 0, 10)
```

Type impacts (base):

| Vulnerability Type | Base Impact | Vulnerability Type | Base Impact |
| :--- | :--- | :--- | :--- |
| `BUFFER_OVERFLOW` | `7.0` | `COMMAND_INJECTION` | `8.5` |
| `FORMAT_STRING` | `7.5` | `SQL_INJECTION` | `7.0` |
| `INTEGER_OVERFLOW` | `5.0` | `PATH_TRAVERSAL` | `6.0` |
| `MEMORY_LEAK` | `3.0` | `HARD_CREDENTIALS` | `5.5` |
| `CODE_EXECUTION` | `8.0` | `USE_AFTER_FREE` | `7.5` |
| `INJECTION` | `7.5` | `DOUBLE_FREE` | `7.0` |
| `UNINITIALIZED_VAR` | `3.5` | `SHELLCODE` | `8.5` |
| `NULL_POINTER` | `4.0` | `UNKNOWN` | `3.0` |

---

## 9. Call graph, reachability, and paths-to-entry

### 9.1 Call graph

`_build_call_graph` tries 3 methods in order:

1. `agCj` — dedicated call graph JSON (fastest)
2. `aflj` callrefs — modern r2 field
3. `pdfj` — parses call opcodes per function (universal fallback, capped at 200 functions)

Logs edge counts from each method so you can see which one worked. When a fallback limit is reached
(`callrefs examined 500/500`, `pdfj examined 200/200`) the report prints a `!! Limit reached` warning: the graph is
incomplete, so reachability and "not reachable" labels may be wrong. Disassembly call edges are direct only; callbacks
registered through function pointers (window procedures, `CreateThread` targets, timers, vtables) are recovered
separately as address-taken references (9.2).

### 9.2 Reachability

`_compute_reachability` seeds from:

- Named entries: `main`, `_start`, `WinMain`, `entry0`, `entry`, `init`
- PE entry point from `iej`
- All exports from `iEj`

Then BFS. Findings in unreachable functions get confidence `−0.20` and severity `−2.0`.

**Address-taken functions** (`src/addrtaken.py`, `_add_address_taken_edges`, PE x86/x64, native only): references to a
function's address that are not calls are found with byte patterns: `push imm32` / `mov r32, imm32` / `mov [mem], imm32`
(x86), `lea r64, [rip+disp]` (x64), and pointer-sized values in data sections (tables, vtables, `WNDCLASS`
structures). A reference inside a function becomes a low-confidence edge `caller -> target` (source `address_taken`,
confidence `0.30`) in the call graph (and thus in paths-to-entry); a pointer found only in data becomes an extra
reachability root. The report shows `Indirect refs: N address-taken call edge(s) and M data-pointer root(s)`.
These are hints: an immediate can coincide with a function address (targets must be known function starts and the
reference must look like an instruction operand).

**Guards:** if the call graph is empty (r2 failed), or reachability covers `< 20%` of functions, a warning is logged and `_reachable_unavailable=True` is set. Downstream, injection/persistence APIs without reachable XRefs are downgraded.

### 9.3 Paths-to-entry

`_compute_paths_to_entry` BFS's from the PE entry point only (not exports, not TLS) and returns `{function_addr: (distance, [path])}`.

This is used by `_scan_interesting_strings` to annotate each artifact:

```text
[known_malware] 0x1800092d0  mssecsvc.exe
            refs: sym.launcher.dll_PlayGame
            path: 0x1800015ec -> 0x180002448 -> 0x180003870 -> 0x1800011a4 (3 hops from entry)
```

Exports dynamically invoked (Wannacry's `PlayGame`) show:

```text
            path: (export - dynamically invoked by host)
```

---

## 10. Threat classification

`_classify_threat` runs all detectors and combines results into a `ThreatReport`.

### 10.1 Packing

- Section names against signatures (`UPX`, `themida`, `.vmp*`, …)
- Per-section entropy (`3× 1KB` samples), `> 7.2` in non-data sections
- `W+X` permissions
- Entry point in high-entropy non-`.text` section

### 10.2 Crypto

`_detect_crypto_constants` — grouped by algorithm:

- SHA256 IVs are grouped: only reported if all 4 IVs are present
- RSA Public Exponent (`0x010001`) is excluded (ubiquitous)
- Base64 alphabet (any of 3 variants) → Base64

### 10.3 IOCs

`_extract_iocs` filters:

- URLs matching `SIGNATURE_URL_PATTERNS` (OCSP, CRL, XML schema, …) → skip
- URLs ending with `.crt`/`.pem`/`.cer`/`.p7b`/`.p7c`/`.p7m`/`.crl`/`.der` → skip. Trailing garbage that follows a
  string in the file (bytes after the NUL, e.g. `...R46.p7c0#`) is removed first (`_clean_url`)
- URLs on certificate-authority hosts (`CA_INFRA_DOMAINS`: sectigo, ssl.com, digicert, globalsign, entrust, …):
  these are AIA/CRL/OCSP addresses from an embedded Authenticode signature, not network IOCs → skip
- Domains in `SIGNATURE_DOMAIN_WHITELIST` → skip
- Domains shorter than 3 chars in base label → skip
- Domains in `GENERIC_TOOL_DOMAINS` (`github`, `samfw`, `samsung`, …) → skip
- IPs that are version-like (`4.0.0.0`), private, loopback, broadcast/mask-like (two or more `255` octets or a
  last octet of `255`, e.g. `5.255.255.255`), or in a version/publickeytoken context → skip
- Strings with `Version=`/`Culture=`/`PublicKeyToken=` → skip

### 10.4 Persistence / anti-debug / injection with xrefs

For each pattern/API:

- Find string matches or imported API
- Cross-reference via `axtj @ vaddr`
- Confidence:
  - **high** — at least one reachable reference
  - **medium** — at least one reference, none reachable
  - **low** — imported/matched but no xref

### 10.5 Shellcode (context-validated)

`_scan_shellcode` restricts to executable sections only, then:

- `e800000000` (`call $+5`) requires the byte after to be `pop reg` (`0x58–0x5f`) or `add esp, imm` (`83 c4` / `81 c4`)
- `0f05` / `0f34` (`syscall`) require entropy `≥ 5.5` nearby
- `d9eed97424` (`fldz + fnstenv`) — real GetPC, not noisy
- `.NET` noise (`DOTNET_NOISE_PATTERNS`) skipped entirely
- Installers (`NSIS`, `Inno Setup`) skip the whole scan

### 10.6 Signature database

`SignatureDB` (`src/signatures.py`) loads `signatures/malware_families.yaml` (or `.json`) and `signatures/behavioral_patterns.yaml`.

- **Families**: literal artifacts, matched against strings. Each match produces `{family, mitre, confidence, severity, note}`.
- **Behavioral patterns**: regexes for `cmdline`, `shell`, `antirecovery`, `lateral`, `sqlish`, `creds`, `format`, `paths`, `debug`. Each has a weight used downstream.

**Graceful fallback:** if the directory is missing, a built-in behavioral set is used, and family detection is disabled with a warning.

### 10.7 Scoring

`_classify_threat` computes an additive `0–100` score (see `OUTPUT.md#3-understanding-the-threat-score` for the full table), plus `evidence_support` — the number of independent hard-evidence categories present:

| Contribution | `evidence_support` |
| :--- | :--- |
| Each unique `known_malware` artifact (cap 3) | `+1` |
| Persistence (high/medium) | `+1` |
| Injection (high/medium) | `+1` |
| Shellcode (high) | `+1` |
| Overlay with embedded executable | `+1` |
| Resources with embedded executable | `+1` |
| Network signal with `≥3` IOCs | `+1` |
| `antirecovery` behavioral | `+1` |
| `lateral` behavioral | `+1` |
| `cmdline` behavioral | `+1` |
| Truncated binary (sections claim > file) | `+1` |
| Large unknown resource (`>1MB`) | `+1` |

`evidence_support` is used by `_confidence_label` in `explain.py` and by `storage.py` for history ranking.

### 10.8 Installer-aware scoring

When `profile['framework']` is `nsis` or `inno_setup`:

| Signal | Behavior |
| :--- | :--- |
| Packing | `0` (stub is packed by design) |
| IOCs | Cap `+5` |
| Behavioral strings | Cap `+5` |
| Anti-debug | Zeroed if `≤2` indicators |
| Shellcode | Skipped entirely |
| Anomalous sections | `0` |
| Overlay (unknown) | `0` |
| Overlay (installer payload) | `0` |
| Embedded exe in resources | Logged but `0` (payload is benign) |

### 10.9 Authenticode

`_detect_overlay` returns `(size, kind)`. It reads the PE security data directory (`_pe_security_dir`) to separate
the certificate table from other trailing data, then classifies the remaining overlay:

| Kind | Meaning |
| :--- | :--- |
| `authenticode` | the overlay is only the certificate table |
| `autoit` | an AutoIt compiled script is appended to the PE (marker GUID / `AU3!EA0x`); 0 points, the behaviour lives in the script (see 10.10) |
| `executable` / `nsis` / `inno_setup` / `zip` / `manifest` | recognised by magic bytes |
| `unknown` | anything else (+5 points outside installers) |

**Signature facts** (`src/authenticode.py`, pure Python, no dependencies): the certificate table is parsed (PKCS#7
SignedData) to report signer and issuer, validity dates, timestamp (countersignature or RFC 3161) and whether the digest
signed in the signature matches the Authenticode hash of the file (`integrity`: `match` / `mismatch` / `unchecked`).
Result in `threat_analysis.authenticode`; the report prints a `Signature:` line.

**Not done**: the signature over the signed attributes, the certificate chain against trusted roots and revocation are
**not** validated. A signature is evidence, never proof: signed malware with stolen certificates exists.

**Score effect**: `-15` (not below 0) only when the signed digest matches the file, the signer certificate is not
self-signed and was valid at signing time (timestamp) or now, **and** there is no hard malicious evidence (known
malware artifact, persistence/injection of medium+ confidence, credential access, high-confidence shellcode). A
`mismatch` (file modified after signing) never lowers the score.

### 10.10 Embedded scripts

`src/embedded.py` (`analyze_embedded`) runs for every PE. It detects AutoIt compiled scripts (marker GUID
`a3484bbe986c4aa9994c530a86d6487d` + `AU3!EA04/05/06`), or AutoIt runtime strings (ASCII or UTF-16) when no marker is
found, and tries to extract the script with `autoit-ripper` (Python API, CLI fallback). The script is saved under
`~/.rpda/embedded/<sha16>/` and analysed statically: behaviours (DLL injection, download, sockets, persistence,
process execution, dynamic execution, file drop, registry, `DllCall`, input automation/capture, clipboard, screen
capture, anti-analysis, crypto, obfuscation), IOCs, and combined patterns (e.g. dropper-like flow). Comments are ignored.
Result: `results['embedded']`. Because the PE of an interpreter-based program is the *interpreter*, its imports describe
the interpreter; the report says so and the cross-reference table (see 14b) adds a `script` column.

---

## 11. Playbooks

`_match_playbooks` supports both schemas:

- **Legacy**: `requires_any` + `min_signals` + `boosts`
- **New**: `requires_all` (list of `{any_of}`/`{all_of}`) + `min_support`
  - optional `when_absent` + `confidence_range`

`when_absent` allows a playbook to be excluded if a forbidden signal is present. Used by `legit_firmware_tool` and
`legit_installer`.

**Confidence cap.** A malware-family label must not claim more confidence than the verdict behind it
(`_cap_playbook_confidence`). Non-`legit_*` playbooks are capped by the static score and `evidence_support`:
`evidence_support < 2` → `0.60`; `score < 40` → `0.65`; `score < 21` → `0.50` (the lowest applies). A capped match
carries `capped_reason` and the report prints a note. `legit_*` playbooks are never capped.

`_extract_signals_from_threat` is profile-aware. It derives additional signals from the profile:

- `serial_io` (framework `dotnet_serial_io`)
- `profile_installer` (framework `nsis`/`inno_setup`)
- `overlay_benign` (overlay kind `authenticode`/`inno_setup`/`nsis`/`zip`/`manifest`/`autoit`)
- `profile_dotnet`/`profile_go`/`profile_rust`

---

## 12. Attack chain

`compute_attack_chain` (`src/chain.py`) maps flat signals into MITRE ATT&CK kill-chain phases:

```text
initial-access → execution → persistence → privilege-escalation
→ defense-evasion → credential-access → discovery → lateral-movement
→ collection → c2 → exfiltration → impact
```

Inputs are classified by heuristic + MITRE technique mapping:

- PE entry, exports, `known_malware` artifacts (executables) → `execution`
- `cmd.exe`/`powershell`/shell → `execution`
- Run keys / `schtasks` / `systemd` → `persistence`
- Injection APIs → `privilege-escalation`
- Anti-debug, shellcode → `defense-evasion`
- `creds` behavioral → `credential-access`
- `lateral` behavioral → `lateral-movement`
- URLs/IPs/domains → `c2`
- `antirecovery`, `.txt`/`readme`/`.lock` artifacts → `impact`

Output:

```json
{
  "phases": [{"phase": "execution", "label": "Execution", "steps": [...]}],
  "summary": "Execution -> Defense Evasion -> Impact",
  "coverage": 3
}
```

Rendered in `resume.txt` and `analysis_*.txt`. Disabled with `--no-attack-chain`.

---

## 13. Function ranking

`compute_interest_scores` (`src/ranking.py`) produces the `START HERE` list. Score is a weighted sum:

| Signal | Points |
| :--- | :--- |
| References malware artifacts | `50 + (5×n, cap +20)` |
| References behavioral strings | `25 + (3×n, cap +15)` |
| Uses suspicious API (inj/pers/anti) | `20 + (2×n, cap +10)` |
| Proximity to entry (0–5 hops) | `(6 − dist) × 8` |
| Not reachable | `−15` |
| Complexity | `+min(cc × 0.5, 10)` |
| Live vulnerability findings | `+min(n × 3, 12)` |

Sorted descending, capped at 25. In TUI, capped at 15 for display.

---

## 14. Auto-decrypt

`_auto_decrypt_strings`:

1. `_detect_xor_decryptors` — for each function, look for `for`/`while` plus a single `^= 0xNN` with `NN ∈ [1, 255]`.
2. `_find_encrypted_string_candidates` — `izzj`, keep strings 8–200 length, printable ratio `< 0.7`, entropy `4.0–7.5`.
3. `_try_xor_decrypt` — brute-force the single-byte key; validate with `_looks_like_plaintext`.
4. Optional ESIL: up to 3 decryptors × 5 candidates, `_emulate_function` with `rdi = candidate_addr`.

Recovered strings surface in `resume.txt`, `analysis_*.txt`, YARA (`$decrypted_*`), and `analysis_*.json['decrypted_strings']`.

---

## 14b. Dynamic verification

`src/dynamic.py` (`DynamicMixin.run_dynamic_verification`). Runs after static
analysis and before reporting; it only annotates findings.

1. **Policy** (`check_safety`): ELF/Linux only; sandbox required unless
   `--dynamic-unsafe`; suspicious verdicts require `--dynamic-allow-malware`
   and a real sandbox; confirmation prompt unless `--dynamic-yes`.
2. **Execution**: binary copied to a 0700 temp dir; wrapped by
   `sandbox_prefix` (bwrap/firejail/docker: no network, writable workdir only);
   setrlimit (CPU, FSIZE, NOFILE, CORE); process-group kill on timeout; output
   to size-capped files.
3. **Scenarios** (`build_scenarios`): no input, seeds (`@@`), light mutations,
   deduplicated and capped.
4. **Per scenario**: callgrind (`--dump-instr=yes`, uncompressed) for coverage,
   memcheck (`--xml=yes`) for errors. XML parser tolerates truncation.
5. **Address mapping**: callgrind addresses are object-relative in the
   Valgrind build used; memcheck frame ips are absolute. `calibrate_base` and
   `calibrate_error_base` vote on the load base; if ambiguous the result is
   `NOT_RUN` rather than a guess.
6. **Correlation** (`determine_status`): only frames in the main object are
   attributed to a finding; `KIND_COMPAT` maps vulnerability types to memcheck
   kinds (use-after-free requires a "free'd" block). Call sites come from
   `axtj @ sym.imp.<api>` restricted to the function range.
7. **Result**: `results['dynamic']`, per-finding `dynamic_status`,
   `dynamic_evidence`, `triage`; unattributed errors are listed separately.

### Emulation backend (PE)

`select_backend` picks the backend (ELF→valgrind, PE→emulate; .NET unsupported).
`dynamic_emu.py` runs Speakeasy in a worker subprocess (`python -m <pkg>.dynamic_emu`,
rlimits, SIGALRM + outer kill, optional bwrap/firejail) which dumps the report as JSON.
`parse_speakeasy_report` is tolerant of schema differences; `determine_status_emu` maps API
calls observed per function (address = runtime pc − (loaded base − ImageBase)) to the same
states. Behavioural types (command/code exec, injection) can reach `CONFIRMED`; memory types
cap at `REACHED_CLEAN`. Only API calls are recorded, so `NOT_REACHED` is weaker than with Valgrind.

### Emulation details (PE)

- **Schema**: `parse_speakeasy_report` understands the `runs`/`events` layout (api, mem_alloc, mem_free,
  process_create, file_open/read, module_load, reg_open_key, thread_create, exception) and falls back to the worker
  log. The raw report is saved to `~/.rpda/emu_report.json`.
- **Behaviours** (`detect_behaviors`): heuristic rules over the call stream (elevated process creation, injection,
  executable memory, download, persistence, process creation, network, anti-debug, file drop, anti-VM, dynamic API
  resolution), each with evidence lines.
- **Faults and coverage**: an emulator fault ends coverage; the report says where (`INCOMPLETE COVERAGE`). A
  fault is usually an emulator limit, not a sample bug.
- **Deep pass**: after an early stop, suspicious/main-like functions chosen from the static call graph
  (`select_call_targets`, up to 6) are called directly in fresh emulator instances (`_worker_deep`); results are
  merged (`merge_trace`) with relabelled entry points. `--dynamic-no-deep` disables it. Raw data:
  `~/.rpda/emu_deep.json`.
- **Cross-check** (`cross_check`): imported capability APIs (static) against APIs observed at runtime, per family,
  plus APIs resolved at runtime through `GetProcAddress`.

### Wine backend (PE, real execution)

`src/dynamic_wine.py` + `DynamicMixin._dyn_run_wine`. Primary with `--dynamic-backend wine`, or next to the
emulation with `--dynamic-wine`.

- Runs inside **bwrap** (read-only root, `--unshare-all`, no network, `--cap-drop ALL`, private tmpfs for `/run/user/<uid>`),
  under `xvfb-run` (needs `xauth`), with a throw-away `WINEPREFIX` under the workdir, the `Z:` drive removed and
  `WINEDEBUG=-all,+relay`. docker is not supported for Wine; no sandbox → only with `--dynamic-unsafe`, never for suspicious samples.
- `parse_relay_file` streams the relay log and keeps only calls whose return address lies inside the PE image
  (ImageBase..+SizeOfImage), so the Wine/CRT startup noise is dropped (`total` vs `issued by the sample` is reported).
- rlimits (RLIMIT_FSIZE 2 GB, CPU = timeout + 300 s) are applied outside the sandbox by the caller, since they cannot be
  raised from inside it. Exit code 124 = ended by the timeout (normal for GUI programs). The raw log (first 20 MB) is
  kept at `~/.rpda/wine_last.log`.
- **Health checks**: the prefix-init (`wineboot`) output is inspected; errors such as `import_dll`, `loader_init`,
  `Unimplemented function` or `failed to start` mean Wine itself is broken (missing `wine32`/i386, mixed
  installations) and the report says so instead of showing empty results. Wine processes already running on the
  machine (`wineserver`, `winedevice.exe`) are reported because they can break a fresh run. `RPDA_WINE=/path/to/wine`
  selects the binary; the report prints `wine used: <path> (<version>)`.
- Wine is **not a security boundary**: suspicious samples only with `--dynamic-allow-malware`; a disposable VM is the
  recommended environment for real malware.

### Interactive Wine (`--dynamic-wine-gui`)

Same as the Wine backend, but the sample gets a visible window so a person can use a GUI program. rpda starts
**Xephyr** (a nested X server shown as one window on the user's session) on a free display number and binds
**only that server's socket** into the bwrap sandbox: the sample never sees the real X/Wayland session (no keylogging or
screenshots of other windows, no shared clipboard) and has no network. Requires bwrap, Xephyr and a graphical session.
The run ends when the window is closed or after `max(--dynamic-timeout, 300)` seconds; Xephyr is always terminated
afterwards. The trace covers only what the person triggered.

### Cross-reference (`src/crossref.py`)

`build(results)` joins four sources per capability family: static imports, embedded script behaviours (mapped to
families), emulation and Wine. A source that did not run or recorded no calls shows `-`, not `0`. Insights flag
cases such as "the script shows X but neither dynamic run observed it". `--show-all-data` lists the observed and
missing APIs per family.

### VULNERABILITY ASSESSMENT

`vulnreport.py` builds one structure (`build`) rendered as text (report) and Markdown (TUI
`VULNERABILITIES` leaf). `mdformat.py` turns the full text report into Markdown for the RESUME tab.

Design rule: dynamic evidence never multiplies or alters `threat_analysis`.
Coverage is function/call-site level, so absence of a hit is never treated as
contradiction of a static finding. See `docs/DYNAMIC_ANALYSIS.md`.

---

## 15. Storage and history

`ReportStore` (`src/storage.py`) — SQLite at `~/.rpda/db.sqlite`:

- `samples` table: `sha256`, `name`, `path`, `verdict`, `score`, `family`, `evidence_support`, `analyzed_at`
- `iocs` table: `sha256`, `kind`, `value`
- `strings_fts` — FTS5 full-text search over interesting strings

Reports are also saved as `~/.rpda/reports/<sha256>.json` with atomic writes (`tmp` + `os.replace`).

CLI: `--history`, `--show <sha>`, `--search <query>`, `--search-ioc <value>`, `--search-family <name>`.

`--save` is the default (saves to DB). `--no-save` disables it.

---

## 16. Annotations

`AnnotationStore` (`src/annotations.py`) — persistent analyst notes at `~/.rpda/annotations.json`.

Schema v2:

```json
{
  "<sha256>": {
    "<addr>": {
      "comment": "function note",
      "name": "renamed_function",
      "tag": "safe|malicious|suspect|analyzed|null",
      "line_comments": {"5": "line 5 note"},
      "var_renames": {"iVar1": "buffer"},
      "updated_at": "ISO8601"
    }
  }
}
```

Populated via TUI (`K`, `L`, `N`, `V`, `t`) or via `.c` round-trip:

- `export_c`, `export_c_function` — dump annotated pseudocode (no line numbers, inline `// [rpda]` markers)
- `import_c` — state-machine parser accepts `// text` and `// [rpda] text`, inline or standalone, trailing or header-anchored

Exports available in TUI (`S`/`X`/`R`/`E`) to `txt`, `c`, `r2` script, Ghidra `.py`.

---

## 17. TUI

`src/tui.py` — Textual-based interactive UI. Activated with `--tui`.

Layout: `CHAIN/RANK` (left) | `DETAIL` (center) | `IOC/MITRE` (right).
Layout cycles with `w` between `3col` / `2col` / `focus-detail` / `focus-chain`.

Panes: `[`/`]` to navigate, `Tab`/`Shift+Tab` to cycle focus.

Modal dialogs:

- `PromptScreen` — single-line input (rename, goto, line comment)
- `SearchScreen` — full-text search over strings/functions/IOCs
- `HelpScreen` — keybindings

Editor integration (external editors via `suspend()` + `subprocess`):

- `O` / `o` — export current function `.c` and open in `$EDITOR`
- `I` / `i` — reimport edits from the last-opened `.c`

Editor resolution priority:

1. `--editor` flag
2. `RPDA_EDITOR` env var
3. `~/.rpda/config.json` → `"editor"` key
4. `$EDITOR` env var 5. `$VISUAL` env var
6. `a2` (project preference)
7. `nano`
8. `vim`
9. `vi`

---

## 18. Explain mode

`src/explain.py` — activated with `--explain`. Renders a step-by-step verdict chain:

- **STEP 1** — BINARY PROFILE
- **STEP 2** — VULNERABILITY FILTER (with suppression breakdown)
- **STEP 3** — THREAT SIGNALS (with xref status and `path_to_entry`)
- **STEP 4** — SCORE COMPUTATION (best-effort or exact if `score_breakdown`)
- **STEP 5** — VERDICT (threshold rule + result)
- **STEP 6** — PLAYBOOK MATCH (with per-playbook fail reasons)
- **CONSISTENCY CHECK** (contradiction detection)

ASCII markers only (`[+]`, `[ ]`, `[!]`) for maximum terminal compatibility.

---

## 19. Where things live in the code

| Concern | File / Function(s) |
| :--- | :--- |
| PE parsing (no r2) | `pe.py` — `PE` class, `classify_resource_blob` |
| RE context orchestration | `re_context.py` — `ReContextMixin` |
| Signature DB | `signatures.py` — `SignatureDB` |
| Storage / history | `storage.py` — `ReportStore` |
| Attack chain | `chain.py` — `compute_attack_chain`, `render_attack_chain` |
| Function ranking | `ranking.py` — `compute_interest_scores` |
| Explain mode | `explain.py` — `generate_explanation` |
| TUI | `tui.py` — `RpdaApp`, `run_tui` |
| Annotations | `annotations.py` — `AnnotationStore` |
| Radare2 connection | `radare.py` — `_check_radare2`, `_connect_to_radare2`, `_execute_radare2_command` |
| Profile detection | `radare.py` — `_detect_language_and_framework` |
| Decompilation | `radare.py` — `_detect_available_decompilers`, `_get_decompiled_*` |
| Call graph | `radare.py` — `_build_call_graph` |
| Reachability | `radare.py` — `_compute_reachability` |
| Paths to entry | `radare.py` — `_compute_paths_to_entry` |
| Taint | `vulnerabilities.py` — `_taint_analysis`, `_propagate_taint_interprocedural` |
| Sink detection | `vulnerabilities.py` — `_detect_vulnerabilities_in_code`, `_classify_call`, `_analyze_sink_semantics` |
| Severity | `vulnerabilities.py` — `_compute_severity` |
| Threat | `threat.py` — all `_detect_*` and `_classify_threat` |
| Playbooks | `rules.py` — `_match_playbooks`, `_extract_signals_from_threat` |
| Auto-decrypt | `decrypt.py` — all `_*_decrypt*` |
| ESIL | `radare.py` — `_emulate_function` |
| Resume / report | `reporting.py` — `generate_resume_file`, `generate_detailed_report` |
| YARA / harnesses / Ghidra | `reporting.py` — `_generate_yara_rule`, `_generate_fuzz_harnesses`, `_export_ghidra_script` |
| Delta | `reporting.py` — `_finding_identity`, `compare_analyses` |
| Batch | `batch.py` — `run_batch_mode` |
| Dynamic verification | `dynamic.py` — `DynamicMixin`, `check_safety`, `parse_memcheck_xml`, `parse_callgrind`, `determine_status` |
| Emulation backend | `dynamic_emu.py` — `parse_speakeasy_report`, `determine_status_emu`, `detect_behaviors`, `cross_check`, `_worker`, `_worker_deep` |
| Wine backend | `dynamic_wine.py` — `parse_relay_file`, `build_inner_command`, `wine_boot_broken`, `running_wine_processes`, GUI helpers; `dynamic.py` — `_dyn_run_wine` |
| Authenticode | `authenticode.py` — `parse`, `pe_authenticode_hash`, `summary_line` |
| Address-taken functions | `addrtaken.py` — `find_address_taken`, `classify`; `radare.py` — `_add_address_taken_edges` |
| Embedded scripts | `embedded.py` — `analyze_embedded`, `extract_autoit`, `analyze_script` |
| Cross-reference table | `crossref.py` — `build`, `render_text`, `render_markdown` |
| Background analyses (TUI) | `jobs.py` — `build_command`, `AnalysisJob`, `JobManager`; `tui.py` — `NewWorkspaceScreen`, `JobsScreen` |
| Vulnerability section | `vulnreport.py` — `build`, `render_text`, `render_markdown` |
| Report → Markdown | `mdformat.py` — `report_to_markdown` |
| Corpus regression | `tools/corpus.py` |
| CLI | `cli.py` — `main` |
| Entry point | `rpda.py` |
