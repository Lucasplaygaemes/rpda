# RPDA (Reverse Programs Binary Analysis)

RPDA is an beginner's tool coded with the help of AI, is made for helping my workflow of Reverse Engineering and binary analysis, he should be used for static analysis, decompilation, and security auditing tool for binary executables. It is built in Python using **Radare2** (`r2pipe` / `r2mini`) as its reverse engineering engine.

## Key Features

- **Function Analysis & Metrics**: Extracts cyclomatic complexity, basic block counts, function arguments, and signatures.
- **Multi-Chain Decompilation**: Automatically utilizes multiple integrated decompiler backends (Ghidra `pdg`, r2dec `pdd`, r2 `pdc` / `pdf`) and performs cross-decompiler agreement validation.
- **Vulnerability & Pattern Detection**:
  - Identifies dangerous functions (Buffer Overflow, Format String, Use-After-Free, Double-Free, Command/SQL Injection, Path Traversal, etc.).
  - Performs semantic analysis of sinks by evaluating stack buffer allocations against input sizes.
- **Taint Analysis**:
  - Intraprocedural tracking of untrusted data sources (`argv`, `getenv`, `recv`, `read`) through assignments and sanitizers.
  - 1-level interprocedural taint propagation across the call graph.
- **Security Mitigations**: Checks binary hardening flags including PIE, NX, Stack Canaries, RELRO, and Fortify Source.
- **Call Graph & Reachability Analysis**: Constructs forward/reverse call graphs (`agCj`) and computes reachability starting from entry points (`main`, `_start`, exports) to filter out false positives in unreachable code.
- **Threat Classification**:
  - Detects packers (UPX, Themida, VMProtect, etc.), high-entropy sections, and entrypoint anomalies.
  - Searches for cryptographic constants (AES, TEA, MD5, SHA256, CRC32) and string patterns (Base64 variants).
  - Extracts Indicators of Compromise (IPs, URLs, domains, emails, mutexes, registry keys, file paths).
  - Identifies persistence mechanisms, anti-debugging/VM techniques, and process injection APIs mapped to MITRE ATT&CK.
- **Automated Artifact Generation**:
  - Produces detailed human-readable text and JSON report outputs.
  - Creates executive summary reports (`resume.txt`) highlighting top findings.
  - Automatically builds C fuzzing harness templates for testing vulnerable functions.
  - Generates YARA rules based on extracted IOCs and binary characteristics.
  - Performs differential analysis (Delta Analysis) against baseline scan results.

---

## Requirements & Decompiler Plugins

RPDA requires **Radare2** installed on the system.

### 1. Radare2 Installation

On Linux (Debian/Ubuntu):
```bash
sudo apt install radare2
```

On Arch Linux:
```bash
sudo pacman -S radare2
```

### 2. Recommended Decompiler Plugins

To allow RPDA to use Ghidra and r2dec in its decompilation fallback chain, install the official decompiler plugins via Radare2's package manager (`r2pm`):

```bash
# Initialize r2pm
r2pm init

# Install r2dec (JavaScript-based decompiler)
r2pm -i r2dec

# Install r2ghidra (Ghidra decompiler plugin)
r2pm -i r2ghidra
```

### 3. Python Dependencies

Install the required Python package:
```bash
pip install r2pipe
```

---

## Usage Examples

RPDA is executed via command-line arguments. Below are common usage commands:

### Standard Full Analysis
Runs static analysis, checks mitigations, classifies threats, and outputs reports to `./analysis_output/`:
```bash
python rpda.py /path/to/binary
```

### Custom Output Directory
```bash
python rpda.py -o ./custom_results /path/to/binary
```

### Generate Fuzzing Harnesses
Generates C harness source files for targeted functions with high-confidence findings:
```bash
python rpda.py --gen-harnesses /path/to/binary
```

### Generate YARA Rule
Auto-generates a YARA rule based on extracted signatures and IOCs:
```bash
python rpda.py --gen-yara /path/to/binary
```

### Differential Analysis (Delta Comparison)
Compares current analysis results against a previous run's JSON baseline:
```bash
python rpda.py --compare analysis_output/analysis_OLD.json /path/to/binary
```

---

## Output Artifacts (`analysis_output/`)

Upon completion, RPDA generates the following files in the target output folder:

- `analysis_YYYYMMDD_HHMMSS.json`: Raw structured dataset containing functions, metrics, taint paths, and threat details.
- `analysis_YYYYMMDD_HHMMSS.txt`: Comprehensive human-readable text report.
- `resume.txt`: Executive summary featuring top vulnerabilities ranked by severity, accompanied by relevant pseudocódigo snippets.
- `harnesses/`: Folder containing generated C fuzzing harnesses (when `--gen-harnesses` is enabled).
