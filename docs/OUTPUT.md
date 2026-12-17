# Output Artifacts

What RPDA writes, and how to read it.

---

## 1. Artifacts by mode

Every run writes to `--output-dir` (default `./analysis_output/`) in a
**per-binary subdirectory** `<name>_<sha12>/` where `<sha12>` is the first
12 hex chars of the SHA256.

Runs are **numbered** so re-analysis never overwrites:
`analysis.json` → `analysis1.json` → `analysis2.json` …

### 1.1 Always

| File                                | Description                                         |
| ----------------------------------- | --------------------------------------------------- |
| `<name>_<sha12>/analysis-N.json`     | Complete structured result (see §5)                 |
| `<name>_<sha12>/analysis-N.txt`      | Human-readable comprehensive report                 |
| `<name>_<sha12>/resume-N.txt`        | Executive summary (top findings + chain + ranking)  |
| `reverse_analysis.log`               | Timestamped log of all operations                   |

### 1.2 With `--save` (default)

Same artifacts as above, plus:

| File                     | Description                        |
| ------------------------ | ---------------------------------- |
| `~/.rpda/reports/<sha256>.json` | Full report for `--show` |
| `~/.rpda/db.sqlite`      | History, IOCs, FTS5 string index   |

### 1.3 With `--gen-harnesses`

`<name>_<sha12>/harnesses/harness_<func>_<addr>.c`

### 1.4 With `--gen-yara`

`<name>_<sha12>/<binary>.yar`

### 1.5 With `--ghidra`

`<name>_<sha12>/<binary>_ghidra.py`

### 1.6 With `--compare`

`<name>_<sha12>/delta_YYYYMMDD_HHMMSS.json`

### 1.7 With `--llm`

| File                  | Description                          |
| --------------------- | ------------------------------------ |
| `verified.json`       | Per-finding LLM verdicts             |
| `resume_verified.txt` | Human-readable LLM summary           |
| `verified_cache.json` | Cache (avoid re-asking identical inputs) |

### 1.8 With `--batch`

| File                 | Description                                       |
| -------------------- | ------------------------------------------------- |
| `batch_summary.json` | Consolidated per-sample + aggregates + families   |
| `batch_summary.md`   | Markdown table                                    |
| `<sample>/`          | Per-sample directory (same as single-file mode)   |

### 1.8b With `--dynamic-verify`

Results are in the printed report (`VULNERABILITY ASSESSMENT`
section + a `Dynamic:` line per finding) and in the result dict under
`dynamic`, and per finding as `dynamic_status`, `dynamic_evidence`, `triage`.
Temporary Valgrind artifacts are deleted after the run. Debug copies of the raw data are kept in `~/.rpda/`:

| File | Description |
| ---- | ----------- |
| `~/.rpda/emu_report.json` | Raw Speakeasy report of the last emulation |
| `~/.rpda/emu_deep.json`   | Raw data of the emulation deep pass |
| `~/.rpda/wine_last.log`   | First 20 MB of the last Wine relay log |
| `~/.rpda/embedded/<sha16>/` | Scripts extracted from embedded-script executables (AutoIt) |

### 1.9 From TUI (annotations exports)

Press `S`/`X`/`R`/`E` inside the TUI to save:

| File                                     | Format                       |
| ---------------------------------------- | ---------------------------- |
| `<name>_annotated.txt`                   | Human-readable annotated report |
| `<name>_annotated.c`                     | Pseudocode + inline comments |
| `<name>_annotated.r2`                    | Radare2 script (`afn`, `CC`, `afvn`) |
| `<name>_annotated_ghidra.py`             | Ghidra Python script         |
| `<name>_0x<addr>.c`                      | Per-function export (from `O`) |

---

## 2. `resume-N.txt` — the executive summary

Structure:

```
================================================================================
RESUME — TOP FINDINGS
================================================================================
Binary    : SamFwTool.exe
Path      : /home/user/SamFwTool.exe
Timestamp : 2026-11-14 21:59:14
Profile   : language=dotnet framework=dotnet_serial_io (high)
Mitigations: PIE=yes  NX=yes  Canary=no  RELRO=unknown  Fortify=no
Filter     : confidence > 0.70
Showing    : 0 of 0 qualifying findings (by severity)
Suppressed : 44 finding(s) filtered by profile
```

### 2.1 THREAT CLASSIFICATION section

```
Verdict  : NORMAL (score 0.0/100)
Reasons  :
  - IOCs: 3 URLs, 2 IPs, 3 domains
  - authenticode-signed (-15 from 15)
MITRE    : T1486
Overlay  : 8280 bytes (authenticode)
Signature: Example Publisher Ltd (issued by Example CA); cert valid 2024-01-02..2026-01-02; timestamped 2025-03-04 10:11:12; signed digest MATCHES the file [chain/signature not validated]
Crypto   : SHA256 (full implementation)
Likely family:
  - Firmware / Diagnostic Tool (0.85) — Serial/firmware tool
      signals: serial_io, overlay_benign
  (for non-legit_* families the confidence is capped by the score/evidence; a note says so:
      note: confidence limited by evidence_support=1, score 39<40 (weak evidence for a family label))
URLs     : 3
IPs      : 2
Domains  : 3
```

### 2.2 ATTACK CHAIN section

```
================================================================================
ATTACK CHAIN (kill-chain narrative)
================================================================================
Coverage: 3 phase(s)
Flow    : Execution -> Defense Evasion -> Impact

[Execution]
  - PE entry entry0 @ 0x1800015ec  (high)
  - Export PlayGame @ 0x1800011a4 (dynamically invoked by host)  (high)
  - WannaCry: mssecsvc.exe  (high)
  - WannaCry: tasksche.exe  (high)
  - cmd.exe /c "%s"  (medium)

[Defense Evasion]
  - IsDebuggerPresent (API) [T1622, low]  (low)

[Impact]
  - T1486  (high)
  - WannaCry: qeriuwjhrf  (high)
```

### 2.3 SUPPRESSED FINDINGS section

```
================================================================================
SUPPRESSED FINDINGS (profile-based filtering)
================================================================================
  [FILE_IO     ] × 23  benign capacity (FILE_IO)
      method.SamFwTool.Form1.afaG...:103  IniFile.Read
      ...
  [SERIAL_IO   ] × 11  benign capacity (SERIAL_IO)
      method...PSvlqGOkekPIBgBGCjlVbxeDRjgN:280  SerialPort.Open
  [CONSOLE_IO  ] × 10  benign capacity (CONSOLE_IO)
      method...MoveNext:224  Console.WriteLine
```

### 2.4 START HERE section

```
================================================================================
START HERE — FUNCTIONS BY INTEREST
--------------------------------------------------------------------------------
   1. [ 55.5]  sym.launcher.dll_PlayGame  @ 0x1800011a4
       - references 3 malware artifact(s)
   2. [ 49.0]  fcn.18000137c  @ 0x18000137c
       - 1 hop(s) from entry
   3. [ 42.0]  fcn.180003228  @ 0x180003228
       - 2 hop(s) from entry
```

### 2.5 INTERESTING STRINGS section

```
  [known_malware] 0x1800092d0  mssecsvc.exe
            refs: sym.launcher.dll_PlayGame
            path: 0x1800015ec -> 0x180002448 -> 0x180003870 -> 0x1800011a4 (3 hops)
  [known_malware] 0x180042414  tasksche.exe
            refs: sym.launcher.dll_PlayGame
            path: (export - dynamically invoked by host)
```

---

## 3. `analysis-N.txt` — full report

Sections in order:

1. **BINARY PROFILE** — name, path, language, framework, indicators, mitigations
2. **TOOLCHAIN FINGERPRINT** — compiler, arch, subsystem, PDB path, Rich header, truncation warning
3. **ENTRY POINTS** — pe_entry, exports, TLS callbacks
4. **RESOURCES** — embedded executables highlighted with ⚠
5. **HASHES** — SHA256, imphash, ssdeep, per-section MD5
6. **EXECUTIVE SUMMARY** — verdict, class, top signals, vuln count, time
7. **ATTACK CHAIN** — kill-chain narrative (if enabled)
8. **WHY THIS VERDICT?** — compact reasoning (see `--explain` for full)
9. **SUPPRESSED FINDINGS** — what was filtered and why
10. **START HERE** — top functions by interest
11. **THREAT CLASSIFICATION** — full report
11a. **EMBEDDED SCRIPT** — for AutoIt-compiled executables: kind, extraction result, script behaviours and IOCs (see 3.1)
11b. **VULNERABILITY ASSESSMENT** — static count, how findings were verified (Valgrind / emulation / Wine / not run), isolation, per-finding result table; for PE: emulation block, `WINE EXECUTION`, `CROSS-REFERENCE` (see 3.2)
12. **FUNCTIONS WITH VULNERABILITIES** — non-suppressed findings
13. **INTERESTING STRINGS** — with path and refs, deduped

### 3.1 EMBEDDED SCRIPT

```
EMBEDDED SCRIPT:
------------------------------------------------------------
  Kind        : autoit (marker AU3!EA06 at file offset 0x6f2a0)
  Extraction  : <result of autoit-ripper: how many scripts were extracted, or why not>
  Script      : <name> (<n> lines, <n> chars)
  Saved to    : ~/.rpda/embedded/<sha16>/...
  Script behaviours (heuristic, review manually):
    [HIGH] DOWNLOAD: <title> (<n> site(s))
        <evidence line>            (3 per behaviour; all of them with --show-all-data)
  !! <combined pattern, e.g. dropper-like flow>
  URLs      : ...                  (first 8; all with --show-all-data)
  Note        : Imported capability evidence in this report describes the AutoIt interpreter runtime ...
```

`Kind : autoit (no script marker found)` means AutoIt runtime strings exist but the compiled-script marker was not
found (the script may be encrypted, stripped or stored in a form the scan misses). The overlay kind `autoit` in the
threat section means the script is appended to the PE.

### 3.2 Dynamic sections of a PE

- **Emulation**: API call count, `INCOMPLETE COVERAGE` line (where the emulator stopped and why, deep-pass results),
  `STATIC vs DYNAMIC` per capability family, `SUSPICIOUS BEHAVIOURS` with evidence, top APIs, call timeline,
  emulator events, faults. Not observed ≠ absent.
- **WINE EXECUTION**: `wine used:` (binary and version), isolation, relay statistics (`total` calls vs calls `issued by
  the sample`, threads, timeout/exit code; exit 124 = ended by the timeout), notes (`!!` lines: Wine broken, stale Wine
  processes, probed for Wine, unimplemented functionality), prefix-init output when something failed, and the raw log
  path. If it prints `WINE IS BROKEN ON THIS MACHINE`, the results are about Wine, not about the sample.
  `mode: INTERACTIVE` marks a `--dynamic-wine-gui` session.
- **CROSS-REFERENCE**: one row per capability family:

```
family         static  script                     emulation    wine
NETWORK             3  DOWNLOAD,SOCKETS              0/3     0/3
```

`static` = imported APIs in the family; `script` = ids of the script behaviours mapped to the family; `emulation`/`wine` =
imported APIs observed / imported. `-` means that source did not run or recorded no calls (not `0`). Insight lines
call out disagreements (e.g. the script shows a capability that neither dynamic run observed).

---

## 4. `--explain` output

Prints a 6-step reasoning chain to stdout:

```
================================================================================
 EXPLAINED VERDICT: NORMAL (score 0.0/100)
 Evidence support: 1   Confidence: MEDIUM
================================================================================

STEP 1 — BINARY PROFILE
  Language : dotnet (high confidence)
  Framework: dotnet_serial_io
  Indicators: bintype=pe, os=windows, arch=cil, SerialPort
  Mitigations: PIE=True  NX=True  Canary=False  RELRO=unknown
  Consequence:
    * .NET firmware tool -> SERIAL_IO/FILE_IO/CONSOLE_IO benign.
    * Playbook 'legit_firmware_tool' is applicable.

STEP 2 — VULNERABILITY FILTER
  Raw findings: 44
  Suppressed  : 44
    |- FILE_IO      x 23
    |- SERIAL_IO    x 11
    |- CONSOLE_IO   x 10
  After filter: 0

STEP 3 — THREAT SIGNALS
  [+] IOCs           3 URLs, 2 IPs, 3 domains
        `- Cap: +15 (.NET framework)
        `- Contributed to score
  [ ] Crypto         none
        `- RSA public exponent excluded (ubiquitous)
  [ ] Anti-debug     none
        `- 4 item(s) found but none counted (no XRef)
  [+] Authenticode   signed
        `- Signed PE (8280 bytes certificate)
        `- Penalty applied: -15

STEP 4 — SCORE COMPUTATION
  Contributions (best-effort):
     varies  IOCs: 3 URLs, 2 IPs, 3 domains
      -15.0  authenticode-signed (-15 from 15)
  FINAL: 0.0

STEP 5 — VERDICT
  score < 21 -> NORMAL
  Result: NORMAL (0.0/100)

STEP 6 — PLAYBOOK MATCH
  [+] Firmware / Diagnostic Tool (0.85)
      matched: serial_io, overlay_benign
  [ ] Legitimate Installer
      failed: missing required: profile_installer

CONSISTENCY CHECK
  [+] shellcode findings are low/medium only (consistent with .NET)
  [+] Verdict and evidence_support are consistent
```

---

## 5. `analysis-N.json` — complete structured result

Key top-level fields:

```json
{
  "binary_info": {...},
  "profile": {
    "language": "dotnet",
    "framework": "dotnet_serial_io",
    "confidence": "high",
    "indicators": [...]
  },
  "re_context": {
    "toolchain": {"compiler": "MSVC", "arch": "x64", "pdb_path": "...", ...},
    "entrypoints": [{"name": "entry0", "addr": "0x...", "kind": "pe_entry"}, ...],
    "resources": [{"path": [...], "magic": "PE_EXECUTABLE", "size": 178432, ...}],
    "hashes": {"sha256": "...", "imphash": "...", "ssdeep": "...", "section_hashes": [...]}
  },
  "mitigations": {...},
  "import_export": {...},
  "functions": [
    {
      "name": "...", "address": "0x...",
      "code_lines": [...], "vulnerabilities": [...],
      "complexity": 8, "basic_blocks": 12,
      "decompiler_used": "pdg", "reachable": true,
      "params": [...]
    }
  ],
  "interesting_strings": [
    {
      "kind": "known_malware",
      "string": "mssecsvc.exe",
      "vaddr": "0x1800092d0",
      "malware_family": "WannaCry",
      "artifact": "mssecsvc.exe",
      "referenced_by": ["sym.launcher.dll_PlayGame"],
      "path_to_entry": {
        "distance": 3,
        "path": ["0x1800015ec", "0x180002448", "0x180003870", "0x1800011a4"]
      }
    }
  ],
  "decrypted_strings": [...],
  "threat_analysis": {
    "verdict": "...", "score": 0,
    "reasons": [...],
    "evidence_support": 1,
    "is_packed": false,
    "crypto_detected": [...],
    "iocs": {...},
    "anomalous_sections": [...],
    "overlay_size": 8280,
    "authenticode": {"present": true, "signer": {"subject_cn": "...", "issuer_cn": "...", "not_before": "...", "not_after": "...", "self_signed": false},
                     "timestamp": {"kind": "rfc3161", "time": "..."}, "integrity": "match", "cert_valid": true,
                     "trust": "not validated (chain, signature and revocation are not checked)"},
    "overlay_kind": "authenticode",     // authenticode | autoit | executable | nsis | inno_setup | zip | manifest | unknown | none
    "persistence_indicators": [...],
    "anti_debug_indicators": [...],
    "injection_indicators": [...],
    "shellcode_indicators": [...],
    "playbook_matches": [...],
    "mitre_techniques": [...],
    "suspicious_strings": [...]
  },
  "embedded": {                         // AutoIt-compiled executables; null otherwise
    "kind": "autoit", "offset": 12345, "extraction": "...",
    "script": {"behaviors": [...], "iocs": {...}}, "script_full": {...}
  },
  "show_all_data": false,
  "attack_chain": {
    "phases": [{"phase": "execution", "label": "Execution", "steps": [...]}, ...],
    "summary": "Execution -> Defense Evasion -> Impact",
    "coverage": 3
  },
  "suppressed_log": [
    {"function": "...", "line": 103, "category": "FILE_IO", "snippet": "...", "reason": "benign capacity (FILE_IO)"}
  ],
  "statistics": {
    "total_functions": 1000,
    "total_vulnerabilities": 0,
    "suppressed_findings": 44,
    "unreachable_findings": 0,
    "interesting_strings": 15,
    "decrypted_strings": 0,
    "analysis_time_seconds": 8.3
  },
  "timestamp": "2026-11-14 21:59:14"
}
```

---

### 5.1 Dynamic verification fields

```json
{
  "dynamic": {
    "status": "DONE",               // DONE | NOT_RUN | UNSUPPORTED
    "backend": "valgrind",          // valgrind | emulate | none
    "engine": "speakeasy",          // emulate only (wine: "wine")
    "isolation": "...",             // emulate only
    "emulation": {"api_calls": 0, "categories": {}, "top_apis": [], "network": [], "files": [], "registry": [], "errors": []},
    "reason": "",
    "sandbox": "bwrap",
    "scenarios": ["no-input", "long:argv"],
    "runs": [{"scenario": "no-input", "tool": "memcheck", "ok": true}],
    "base": 0, "error_base": 1081344, "main_object": "...",
    "counts": {"CONFIRMED": 1, "NOT_REACHED": 4},
    "unattributed": [{"kind": "InvalidRead", "what": "...", "fn": "..."}]
  }
}
```

For PE files the `dynamic` object also carries (when the corresponding part ran): `emulation` extras (`behaviors`,
`coverage_warning`, `timeline`, `events`, `extras`, `cross_check`, deep-pass runs with their entry-point labels),
`wine` (`status`, `stats`, `notes`, `wine_binary`, `wine_broken`, `gui`, `timed_out`, `exit_code`, `cross_check`,
`log_path`). The cross-reference table is computed from these at render time (`crossref.build`).

Each vulnerability gains `dynamic_status` (CONFIRMED, ERROR_OTHER,
REACHED_CLEAN, FUNCTION_REACHED, NOT_REACHED, NOT_RUN, UNSUPPORTED),
`dynamic_evidence` (list of strings) and `triage` (`T1-runtime-evidence`,
`T2-reachable`, `T3-not-exercised`, `T4-unverified`). The static score is never
modified; confidence is raised to at least 0.90 only for `CONFIRMED`, with an
explanatory entry in `context_notes`.

---

## 6. `batch_summary.json` / `batch_summary.md`

Same as before, plus `families` grouping by shared mutex (multi-dimensional
clustering is a future improvement).

---

## 7. `delta_*.json`

Same identity-based delta as before.

---

## 8. Generated YARA rule

Same structure as before, but `shellcode` hex is validated (post-context-check),
and crypto patterns are `AES S-box` / `TEA delta` / etc. (not RSA exponent).

---

## 9. Generated fuzz harness

Same structure as before.

---

## 10. Ghidra script

Same structure as before.

---

## 11. `~/.rpda/annotations.json`

```json
{
  "<sha256>": {
    "0x180002c34": {
      "comment": "entry point. Reads config then decrypts.",
      "name": "orchestrator",
      "tag": "analyzed",
      "line_comments": {
        "4": "magic check",
        "5": "XOR decrypt loop"
      },
      "var_renames": {
        "iVar1": "buffer",
        "arg_0": "config_ptr"
      },
      "updated_at": "2026-11-15T00:28:30.604186Z"
    }
  }
}
```

Populated by TUI or by `import_c` from `.c` round-trip.

---

## 12. SQLite DB (`~/.rpda/db.sqlite`)

Tables:
- `samples(sha256, name, path, verdict, score, family, evidence_support, analyzed_at)`
- `iocs(sha256, kind, value)`
- `strings_fts` — FTS5 over interesting strings

CLI queries: `--history`, `--show <sha>`, `--search <query>`,
`--search-ioc <value>`, `--search-family <name>`.

---

## 13. Log file

`reverse_analysis.log` — timestamped, one line per operation. Filter with
`grep ERROR`, `grep WARNING`, `grep "[pass1]"` for the function-by-function
trace.
