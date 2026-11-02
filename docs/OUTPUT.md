# Output Artifacts

What RPDA writes, and how to read it.
---

## 1. Artifacts by mode

Every run writes to `--output-dir` (default `./analysis_output/`).

### 1.1 Always

| File                            | Description                                  |
| ------------------------------- | -------------------------------------------- |
| `analysis_YYYYMMDD_HHMMSS.json` | Complete structured result (see §5)          |
| `analysis_YYYYMMDD_HHMMSS.txt`  | Human-readable comprehensive report          |
| `resume.txt`                    | Executive summary (top findings by severity) |
| `reverse_analysis.log`          | Timestamped log of all operations            |

### 1.2 With `--gen-harnesses`

| File                                | Description                                                             |
| ----------------------------------- | ----------------------------------------------------------------------- |
| `harnesses/harness_<func>_<addr>.c` | One C harness per high-confidence finding in a function with parameters |

### 1.3 With `--gen-yara`

| File           | Description |
| -------------- | ----------- |
| `<binary>.yar` | YARA rule   |

### 1.4 With `--ghidra`

| File                 | Description                             |
| -------------------- | --------------------------------------- |
| `<binary>_ghidra.py` | Ghidra Python script for Script Manager |

### 1.5 With `--compare`

| File                         | Description                      |
| ---------------------------- | -------------------------------- |
| `delta_YYYYMMDD_HHMMSS.json` | New / fixed / unchanged findings |

### 1.6 With `--llm`

| File                  | Description                                          |
| --------------------- | ---------------------------------------------------- |
| `verified.json`       | Per-finding LLM verdicts                             |
| `resume_verified.txt` | Human-readable LLM summary                           |
| `verified_cache.json` | Cache (avoid re-asking the LLM for identical inputs) |

### 1.7 With `--batch`

| File                 | Description                                                      |
| -------------------- | ---------------------------------------------------------------- |
| `batch_summary.json` | Consolidated per-sample + aggregates + family clusters           |
| `batch_summary.md`   | Markdown table                                                   |
| `<sample>/`          | Per-sample directory with the same artifacts as single-file mode |

---

## 2. `resume.txt` — the executive summary

This is the file you read first after an analysis. Structure:

```
================================================================================
RESUME — TOP FINDINGS
================================================================================
Binary    : /tmp/sample.exe
Path      : /tmp/sample.exe
Timestamp : 2026-11-01 21:03:14
Mitigations: PIE=no  NX=yes  Canary=no  RELRO=partial  Fortify=no
Filter     : confidence > 0.70
Showing    : 12 of 37 qualifying findings (by severity)
```

### 2.1 THREAT CLASSIFICATION section

Present when `--no-threat` is **not** set:

```
================================================================================
THREAT CLASSIFICATION
================================================================================
Verdict  : LIKELY_MALWARE (score 78.5/100)
Reasons  :
  - packed: upx
  - crypto: AES S-box, Base64
  - IOCs: 3 URLs, 1 IPs, 2 domains
  - persistence: 2 (high: 1)
  - anti-debug/VM: 1 (high: 1)
  - injection: CreateRemoteThread (high: 1)
  - crypto + network: possible C2
MITRE    : T1055.002, T1547.001, T1622
Packer   : upx
Crypto   : AES S-box, Base64
Likely family:
  - RAT (confidence 0.87) — Remote Access Trojan — C2 + persistence + injection
      signals: network, persistence, injection, anti_debug
URLs     : 3
  - http://evil.example/gate.php
  - http://backup.evil.example/cmd
IPs      : 1
  - 185.220.101.5
Domains  : 2
  - evil.example
  - evil.example
Mutexes  : 1
  - Global\MsftUsbMon
Persistence:
  - Registry Run key (T1547.001, high)
  - Scheduled tasks (T1053.005, medium)
Anti-debug/VM:
  - IsDebuggerPresent (API) (T1622, high)
Injection:
  - CreateRemoteThread (T1055.002, high)
Shellcode:
  - GetPC via call $+5 at 0x401200 (.text, entropy 5.2, high)
Overlay  : 4096 bytes
Sections : 1 anomalous
```

Reading it top-down:

1. **Verdict + score** — go/no-go
2. **Reasons** — why the score is what it is
3. **MITRE** — techniques, for reporting
4. **Packer** — if packed, everything below might be wrong
5. **Crypto** — indicates obfuscated string handling or network encryption
6. **Likely family** — behavioral hypothesis (RAT, Ransomware, etc.)
7. **IOCs** — directly actionable, ready for blocking / hunting
8. **Persistence / anti-debug / injection / shellcode** — ATT&CK-mapped
   indicators, with confidence
9. **Overlay / Sections** — file-structure anomalies

### 2.2 DECRYPTED STRINGS section

Present when auto-decrypt recovered anything:

```
================================================================================
DECRYPTED STRINGS
--------------------------------------------------------------------------------
  [xor_single_byte] 0x40a000 -> 'http://evil.example/gate.php'
      decrypt function: sub_401234 @ 0x401234 (confidence 0.75)
  [esil_emulation] 0x40a080 -> 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
      decrypt function: sub_401300 @ 0x401300 (confidence 0.65)
```

Each entry has:

- `method`: `xor_single_byte` (direct) or `esil_emulation`
- `encrypted_addr`: where the ciphertext lives
- `decrypted`: the recovered plaintext
- `decrypt function`: which function recovered it
- `confidence`: 0.75 for XOR, 0.65 for ESIL
  These are high-value: decrypted strings often reveal hardcoded C2,
  registry keys, mutex names, or command strings.

### 2.3 INTERESTING STRINGS section

Signals, not findings — string patterns that hint at behavior:

```
================================================================================
INTERESTING STRINGS (signals, not vulnerabilities)
--------------------------------------------------------------------------------
  [shell   ] 0x402000  Shell reference
            text: /bin/sh
            refs: system_cmd, backdoor_shell
  [sqlish  ] 0x403000  SQL string
            text: SELECT * FROM users WHERE name = '
  [creds   ] 0x404000  Possible credential
            text: password=admin123
  [format  ] 0x405000  Dangerous format specifier
            text: %n
```

Kinds:

- `shell` — `/bin/sh`, `bash -c`, etc.
- `sqlish` — SQL statements
- `creds` — password / token / secret patterns
- `format` — `%n`, `%s`, `%x` (potential format strings)
- `paths` — `/etc/passwd`, `/tmp/`, `..`
- `debug` — "debug", "internal error", "assert"
  Up to 5 referencing functions per string.

### 2.4 INDEX section

Top findings by severity:

```
INDEX:
  [01] SEV 9.5  CONF 0.95  Buffer Overflow  —  process_input
  [02] SEV 8.8  CONF 0.90  Command Injection  —  run_command
  [03] SEV 7.5  CONF 0.85  Format String  —  log_message
  [04] SEV 6.0  CONF 0.70  Path Traversal  —  load_config [UNREACHABLE]
```

`[UNREACHABLE]` marks findings in functions not reachable from any entry
point (dead code, or reachable only via indirect calls r2 can't trace).

### 2.5 FINDINGS + PSEUDOCODE section

For each finding:

```
[01] Buffer Overflow
--------------------------------------------------------------------------------
Function     : process_input
Address      : 0x401234
Complexity   : 8  |  Basic blocks: 12
Decompiler   : pdg
Reachable    : yes
Severity     : 9.5/10
Confidence   : 0.95
Line         : 42
Snippet      : strcpy(buf, argv[1]);
Description  : strcpy can cause buffer overflow
Remediation  : Replace with strncpy or strlcpy
Flow         : source 'argv' (line 12) -> buf -> strcpy (NOT sanitized)
Context      : taint: external input reaches 'strcpy' without sanitization; destination buffer 'buf' has 64 bytes; taint: external input reaches 'strcpy' without sanitization
--- Full pseudocode (87 lines) ---
   ...
  40: void process_input(char *input) {
  41:     char buf[64];
>>42:     strcpy(buf, input);
  43:     printf("%s\n", buf);
   ...
```

When the function has more than 300 lines, only a window around the sink
is shown. If the same function has multiple findings, pseudocode is
displayed once (subsequent findings say "already shown above").
The `>>` marker points to the exact line of the finding.
---

## 3. Understanding the Threat Score

The score (0–100) is additive. Thresholds determine the verdict:

| Verdict             | When                                                                                  |
| ------------------- | ------------------------------------------------------------------------------------- |
| `NORMAL`            | Score < 21                                                                            |
| `SUSPICIOUS`        | 21 ≤ score < 41                                                                       |
| `POSSIBLY_INFECTED` | 41 ≤ score < 70 **and** ≥3 legit imports **and** anomaly (overlay, W+X, packed entry) |
| `LIKELY_MALWARE`    | Score ≥ 70                                                                            |
| `PACKED_PROGRAM`    | Packed **and** score < 41 **and** no persistence/injection/anti-debug/shellcode       |

### 3.1 Score composition

| Signal                                 | Points                      |
| -------------------------------------- | --------------------------- |
| Packed                                 | +30                         |
| Entry point in anomalous section       | +20                         |
| Crypto algorithm (per algo, cap at 10) | +5 × n                      |
| URLs + IPs + domains (cap at 25)       | +3 × count                  |
| Mutexes present                        | +5                          |
| Persistence (high/med/low, cap at 35)  | +15/+8/+3 per item          |
| Anti-debug (high/med/low, cap at 30)   | +15/+8/+3 per item          |
| Injection (high/med/low, cap at 35)    | +15/+8/+3 per item          |
| Shellcode (per pattern + per high)     | +8 each, +5 extra per high  |
| Crypto + network                       | +15                         |
| Overlay > 1 KB                         | +10                         |
| Anomalous section                      | +5 each (cap 15)            |
| No PIE **and** no canary **and** no NX | +5                          |
| File I/O imports                       | +3                          |
| Network imports                        | +5 (or +10 if IOCs present) |

### 3.2 Confidence levels

Each persistence/anti-debug/injection indicator gets a confidence:

- **high** — has at least one **reachable** call-site xref
- **medium** — has xrefs, but none reachable
- **low** — imported/matched but no xref
  This is the key difference from naive scanners: a string is not evidence
  unless some reachable code uses it.

### 3.3 The `POSSIBLY_INFECTED` case

This is deliberately specific. It captures the pattern:

> A legitimate-looking program (≥3 of `printf`, `malloc`, `free`, `read`,
> `write`, `exit`, `strlen`, `memcpy`, `fopen`, `fwrite`) that has an
> anomaly (overlay, W+X section, or packed entry point).
> Classic sign of a real tool infected with a dropper, or a legitimate
> installer with an embedded payload. Different from `LIKELY_MALWARE`
> because the static evidence isn't overwhelming; different from
> `SUSPICIOUS` because the anomaly is structural, not behavioral.

### 3.4 Why `PACKED_PROGRAM` is separate

Installers built with NSIS, Inno Setup, or 7-Zip are UPX-packed and would
otherwise score `SUSPICIOUS` just for being packed. The override says:
"packed, but no malicious behavior detected — probably a legitimate
installer. Investigate further if you have reason to."
---

## 4. Understanding LLM verdicts

When `-L` is used, each finding is sent to the LLM with:

- function context
- static finding details
- optional taint flow
- pseudocode (windowed around the sink, up to `--llm-max-lines`)
  The LLM responds with JSON containing a `verdict` and a **literal
  snippet** from the pseudocode.

### 4.1 Grounding check

RPDA validates that the snippet exists in the pseudocode it sent (after
whitespace normalization). Three possible outcomes:

| Grounding                                                                 | Verdict adjustment                                             |
| ------------------------------------------------------------------------- | -------------------------------------------------------------- |
| Snippet found                                                             | Verdict accepted as-is                                         |
| Snippet not found                                                         | Verdict downgraded to `unsure` with note `[snippet not found]` |
| No snippet returned                                                       | Verdict accepted but with reduced trust                        |
| This is the mitigation against LLM hallucination. If the model cites code |
| that doesn't exist, RPDA doesn't trust it.                                |

### 4.2 Verdicts

- `confirmed` — finding is real
- `refuted` — finding is a false positive
- `unsure` — LLM couldn't determine, or grounding failed

### 4.3 `resume_verified.txt`

```
================================================================================
RESUME VERIFIED BY LLM
================================================================================
Model    : qwen3-colibri
Tools    : on
Stream   : off
Audit    : on
Timestamp: 2026-11-01 21:15:02
Total: 10 | Confirmed: 7 | Refuted: 1 | Unsure: 2 | Extras (audit): 3
[01] [CONFIRMED] Buffer Overflow — process_input
     Line orig. : 42
     Confidence : 0.92
     Snippet    : strcpy(buf, input);
     Raciocínio : buf is 64 bytes; input comes from argv with no length check.
     Remediation: Use strncpy(buf, input, sizeof(buf) - 1).
     [+] extra  : Format String — line 58 (confirmed): printf(buf) at line 58
                   uses buf as format string.
...
[02] [REFUTED] Command Injection — run_safe
     Line orig. : 12
     Confidence : 0.15
     Snippet    : system("ls -la");
     Raciocínio : system() is called with a hardcoded literal; no taint.
     Remediation: (none needed)
...
[03] [INCERTO] Path Traversal — read_file
     ...
     Erro       : snippet not found in pseudocode (grounding failed)
```

- `[CONFIRMED]` — keep as-is
- `[REFUTED]` — likely false positive; investigate if it contradicts
  other evidence
- `[INCERTO]` — send to manual review
- `[+] extra` — audit findings the static engine missed

### 4.4 `verified.json` structure

```json
[
  {
    "function_name": "process_input",
    "vuln_type": "Buffer Overflow",
    "original_line": 42,
    "verdict": "confirmed",
    "confidence": 0.92,
    "reasoning": "buf is 64 bytes; input comes from argv with no length check.",
    "remediation": "Use strncpy(buf, input, sizeof(buf) - 1).",
    "snippet": "strcpy(buf, input);",
    "line": 42,
    "valid_grounding": true,
    "extra_findings": [
      {
        "type": "Format String",
        "line": 58,
        "snippet": "printf(buf);",
        "confidence": 0.85,
        "reasoning": "printf(buf) at line 58 uses buf as format string.",
        "remediation": "Use printf(\"%s\", buf).",
        "source": "audit"
      }
    ],
    "error": null
  }
]
```

### 4.5 Cache

`verified_cache.json` is a keyed dict; you never need to read it, but its
existence means re-running the same analysis on the same binary is fast.
Delete it to force a re-ask.
Cache key includes: `function_name`, `decompiler`, pseudocode, finding
line, vuln type, prompt version, `tools` on/off, `stream` on/off. Changing
any of these invalidates the cache for that finding.
---

## 5. `analysis_*.json` — complete structured result

The most reusable artifact. Structure:

```json
{
  "binary_info": {
    "name": "sample.exe",
    "path": "/tmp/sample.exe",
    "size": "...",
    "architecture": "...",
    "info": "..."
  },
  "mitigations": {
    "pie": false,
    "nx": true,
    "canary": false,
    "relro": "partial",
    "fortify": false
  },
  "import_export": {
    "imports": ["..."],
    "exports": ["..."]
  },
  "functions": [
    {
      "name": "process_input",
      "address": "0x401234",
      "size": 240,
      "complexity": 8,
      "basic_blocks": 12,
      "decompiler_used": "pdg",
      "reachable": true,
      "params": ["input"],
      "calls": ["..."],
      "imports": ["..."],
      "exports": [],
      "code_lines": ["void process_input(char *input) {", "..."],
      "vulnerabilities": [
        {
          "type": "Buffer Overflow",
          "function_name": "process_input",
          "line_number": 42,
          "line_content": "strcpy(buf, input);",
          "confidence": 0.95,
          "severity": 9.5,
          "description": "strcpy can cause buffer overflow",
          "remediation": "Replace with strncpy or strlcpy",
          "context_notes": ["..."],
          "taint_flow": "source 'argv' (line 12) -> buf -> strcpy (NOT sanitized)"
        }
      ]
    }
  ],
  "interesting_strings": [
    {
      "kind": "shell",
      "string": "/bin/sh",
      "vaddr": "0x402000",
      "description": "Shell reference",
      "referenced_by": ["system_cmd", "backdoor_shell"]
    }
  ],
  "decrypted_strings": [
    {
      "encrypted_addr": "0x40a000",
      "encrypted_hex": "...",
      "decrypted": "http://evil.example/gate.php",
      "method": "xor_single_byte",
      "decrypt_function": "sub_401234 @ 0x401234",
      "confidence": 0.75
    }
  ],
  "threat_analysis": {
    "verdict": "LIKELY_MALWARE",
    "score": 78.5,
    "reasons": ["..."],
    "is_packed": true,
    "packer_name": "upx",
    "crypto_detected": [{"algo": "AES S-box", "addr": "0x...", "pattern": "..."}],
    "iocs": {
      "urls": [{"value": "http://...", "addr": "0x..."}],
      "ips": [...],
      "domains": [...],
      "emails": [...],
      "mutexes": [...],
      "registry_paths": [...],
      "file_paths": [...],
      "hashes": {"md5": [...], "sha1": [...], "sha256": [...]}
    },
    "anomalous_sections": [{"type": "...", "section": "...", "perm": "..."}],
    "overlay_size": 4096,
    "entrypoint_anomaly": false,
    "persistence_indicators": [...],
    "anti_debug_indicators": [...],
    "injection_indicators": [...],
    "shellcode_indicators": [...],
    "playbook_matches": [
      {
        "name": "rat",
        "category": "RAT",
        "description": "Remote Access Trojan — C2 + persistence + injection",
        "confidence": 0.87,
        "matched_signals": ["network", "persistence", "injection"]
      }
    ],
    "mitre_techniques": ["T1055.002", "T1547.001", "T1622"],
    "notes": []
  },
  "statistics": {
    "total_functions": 87,
    "total_vulnerabilities": 37,
    "complex_functions": 4,
    "vulnerable_functions": 12,
    "unreachable_findings": 2,
    "interesting_strings": 9,
    "decrypted_strings": 4,
    "analysis_time_seconds": 142.3
  },
  "timestamp": "2026-11-01 21:03:14"
}
```

Every field is preserved for downstream consumption (SIEM ingestion,
comparison, ML datasets).
---

## 6. `batch_summary.json` — batch mode

```json
{
  "directory": "./samples",
  "timestamp": "2026-11-01 21:03:14",
  "total_samples": 42,
  "analyzed": 40,
  "errors": [{ "sample": "corrupt.bin", "error": "not a valid executable" }],
  "results": [
    {
      "sample": "sample1.exe",
      "path": "/samples/sample1.exe",
      "verdict": "LIKELY_MALWARE",
      "score": 78.5,
      "is_packed": true,
      "packer": "upx",
      "family": "RAT",
      "family_conf": 0.87,
      "mitre": ["T1055.002", "T1547.001"],
      "num_iocs": 6,
      "decrypted": 4,
      "total_vulns": 12,
      "vulnerable_functions": 5,
      "crypto": ["AES S-box", "Base64"],
      "shellcode": 0,
      "persistence": 2,
      "anti_debug": 1,
      "injection": 1
    }
  ],
  "families": [
    {
      "mutex": "Global\\MsftUsbMon",
      "samples": ["sample1.exe", "sample2.exe", "sample3.exe"]
    }
  ],
  "statistics": {
    "normal": 22,
    "suspicious": 8,
    "possibly_infected": 3,
    "likely_malware": 7,
    "packed": 2,
    "packed_total": 15,
    "with_shellcode": 1,
    "with_persistence": 9,
    "with_injection": 4,
    "with_decrypted_strings": 6
  }
}
```

`families` groups samples that share at least one mutex. A shared mutex is
a strong indicator of same-family-or-campaign.
---

## 7. `batch_summary.md` — batch mode (human)

```markdown
# Batch Analysis — ./samples

**Timestamp**: 2026-11-01 21:03:14
**Samples analyzed**: 40/42

## Verdict Distribution

- NORMAL: 22
- SUSPICIOUS: 8
- POSSIBLY_INFECTED: 3
- LIKELY_MALWARE: 7
- PACKED_PROGRAM: 2
- With shellcode: 1
- With persistence: 9
- With injection: 4
- With decrypted strings: 6

## Samples

| Sample      | Verdict        | Score | Family     | Packed | Crypto           | IOCs | Decrypt | Shellcode | Persist | Inject | Vulns |
| ----------- | -------------- | ----- | ---------- | ------ | ---------------- | ---- | ------- | --------- | ------- | ------ | ----- |
| sample1.exe | LIKELY_MALWARE | 78.5  | RAT (0.87) | yes    | AES S-box,Base64 | 6    | 4       | 0         | 2       | 1      | 12    |
| sample2.exe | LIKELY_MALWARE | 75.2  | RAT (0.85) | yes    | AES S-box        | 4    | 3       | 0         | 2       | 1      | 9     |
| sample3.exe | SUSPICIOUS     | 35.1  | -          | no     | -                | 1    | 0       | 0         | 0       | 0      | 3     |

## Family Clusters (shared mutexes)

- **Global\MsftUsbMon** — samples: sample1.exe, sample2.exe, sample3.exe

## Errors

- corrupt.bin: not a valid executable
```

Quick visual triage: sort by score descending, look at the family column.
---

## 8. `delta_*.json` — delta analysis

```json
{
  "new": [
    {
      "function": "parse_new",
      "type": "Buffer Overflow",
      "confidence": 0.9,
      "severity": 8.5,
      "line": 22,
      "snippet": "strcpy(dst, src);"
    }
  ],
  "fixed": [
    {
      "function": "process_input",
      "type": "Buffer Overflow",
      "confidence": 0.95,
      "severity": 9.5,
      "line": 42,
      "snippet": "strcpy(buf, argv[1]);"
    }
  ],
  "same": [ ... ],
  "summary": {
    "baseline_total": 37,
    "current_total": 32,
    "new": 1,
    "fixed": 6,
    "unchanged": 31
  }
}
```

- `new` — findings present in the current run, absent from the baseline
  (regressions, or new attack surface)
- `fixed` — findings present in baseline, absent now (likely patched)
- `same` — still present
  Finding identity is `sha256(function_name + type + normalized_snippet)`,
  where `normalized_snippet` replaces hex addresses with `0xADDR` and
  decimal numbers with `N`. This survives small recompiles.

---

## 9. Generated YARA rule

```yara
rule rpda_sample_exe
{
    meta:
        author = "rpda"
        description = "Auto-generated by rpda for sample.exe"
        verdict = "LIKELY_MALWARE"
        score = "78.5"
        mitre = "T1055.002 T1547.001 T1622"
        packer = "upx"
        family = "RAT"
        date = "2026-11-01"
    strings:
        $url_0 = "http://evil.example/gate.php" ascii wide
        $url_1 = "http://backup.evil.example/cmd" ascii wide
        $mutex_2 = "Global\\MsftUsbMon" ascii wide
        $reg_3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $ip_4 = "185.220.101.5" ascii
        $crypto_5 = { 637c777bf26b6fc5 }
        $decrypted_6 = "http://evil.example/gate.php" ascii wide
    condition:
        any of ($url_*) or any of ($mutex_*) or any of ($reg_*) or
        any of ($decrypted_*) or (2 of ($ip_*, $domain_*))
}
```

Condition logic:

- `strong_groups` (`$url_*`, `$mutex_*`, `$reg_*`, `$decrypted_*`):
  any single match is enough — these are high-specificity strings
- `weak_groups` (`$ip_*`, `$domain_*`): need 2 matches
- `$crypto_*`: needs 2 weak groups or `$ip_*`/`$domain_*` presence
- `$shellcode_*`: hex patterns that act as additional evidence
  **Review before deploying.** If only weak IOCs are present, the rule may
  match benign software with the same IPs/domains.

---

## 10. Generated fuzz harness

```c
// Generated by rpda — fuzzing harness
// Target   : process_input @ 0x401234
// Findings : Buffer Overflow, Format String
//
// Compile:
//   gcc -fsanitize=address,undefined -g -O1 -o harness_process_input_401234 \
//       harness_process_input_401234.c <object>
// Fuzz:
//   mkdir in out; echo seed > in/a
//   afl-fuzz -i in -o out ./harness_process_input_401234 @@
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void process_input(char *input);
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 1; }
    if (sz > 1024 * 1024) sz = 1024 * 1024;
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 1; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    buf[n] = 0;
    fclose(f);
    process_input(buf);
    free(buf);
    return 0;
}
```

Requirements for a harness to be generated:

- Finding confidence ≥ `--harness-min-conf` (default 0.8)
- Function is reachable
- Function signature has at least one pointer-or-array parameter
  The harness reads a file into a buffer and passes it to the target
  function. To use it, you need to link against the binary or a
  reimplementation of the function — RPDA doesn't do that for you.

---

## 11. Ghidra script

Generated as `<binary>_ghidra.py`; run via **Window → Script Manager →
Run Script** in Ghidra.
The script:

- Adds a bookmark for every finding with `confidence >= 0.5`
- Bookmark category: `rpda_<vuln_type>` (underscored)
- Bookmark comment: `[rpda] <type> (severity X.X/10, confidence 0.YY): <description> | flow: <taint_flow> (decompiled line N)`
- Sets a plate comment on the containing code unit for reachable findings
  Bookmark and comment formats are designed to survive pasting into email
  or ticket systems (no exotic characters, no newlines inside strings).

---

## 12. Log file

`reverse_analysis.log` — every operation, timestamped. Useful for
debugging why a detection didn't fire, or why the LLM failed on a
specific finding.
Log levels:

- `INFO` — normal progress (`[pass1] 10/87: process_input`)
- `WARNING` — non-fatal issues (`call graph empty, assuming all reachable`)
- `ERROR` — command failures (`Error in r2 command 'pdg'`)
  RPDA is designed to be tolerant: an error in one function doesn't stop
  the whole analysis. If a specific detection is consistently missing,
  `grep ERROR reverse_analysis.log` is the first place to look.
