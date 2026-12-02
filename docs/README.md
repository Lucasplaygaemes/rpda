# RPDA — Reverse Programs Deep Analysis

**Static analysis, threat classification, and security auditing for binaries — powered by Radare2, with optional local-LLM verification and an interactive TUI.**

RPDA is a beginner-friendly, optionally an AI-assisted tool for reverse engineering and
malware triage. Point it at a binary; get back a navigable map of
suspicious functions, behavioral families, decrypted strings, IOCs,
attack chain, and ready-to-use YARA rules — in a few minutes. Meant to be
used **before** IDA/Ghidra/radare2, so you know where to point the heavy
tools.

No cloud. No data leaves your machine (LLM is local, via any
OpenAI-compatible endpoint: Colibri, Ollama, llama.cpp, vLLM).

## What it gives you

**Static analysis**

- **Profile detection** (language + framework): .NET, Go, Rust, NSIS,
  Inno Setup, C/C++
- Multi-decompiler chain (Ghidra `pdg` → r2dec `pdd` → `pdc` → `pdf`)
  with cross-agreement validation
- **Semantic call classification** — `File.Open`/`SerialPort.Write`/
  `malloc` are capacity, not vulnerability
- **Benign-capacity suppression** — `FILE_IO`, `SERIAL_IO`, `MEMORY_ALLOC`,
  `NETWORK_IO`, `CONSOLE_IO` don't create findings by themselves
- Intraprocedural taint + **interprocedural taint up to 3 levels**
- Semantic sink analysis (buffer sizes via `afvj`/`afvd`)
- UAF / double-free / format string / overflow detection
- Call graph + reachability filtering + **paths-to-entry**
- Signature DB (37 malware families, 9 behavioral patterns, more to be added soon)

**Threat classification**

- Packer detection (UPX, Themida, VMProtect, …) + entropy + entry-point
  anomalies
- Crypto fingerprinting (AES, TEA, MD5, SHA256 grouped, Base64, ChaCha20)
  — RSA exponent excluded
- IOC extraction with aggressive false-positive filters (signature URLs,
  version-like IPs, generic tool domains)
- **Context-validated shellcode** — `fnstenv` alone isn't shellcode,
  `syscall` alone isn't shellcode
- MITRE ATT&CK mapping for persistence, anti-debug, injection, shellcode
- **Installer-aware scoring** — NSIS/Inno don't trigger malware verdicts
- Behavioral families via Playbooks: RAT, Ransomware, Dropper, Loader,
  Stealer, Coinminer, Backdoor, Rootkit, and **legit_*** playbooks for
  firmware tools and installers
- Auto-decrypt of XOR-encrypted strings via ESIL emulation

**RE workflow (new in recent versions)**

- **Attack chain narrative** — kill-chain ordered from flat signals
  (`Execution -> Defense Evasion -> C2 -> Impact`)
- **Function interest ranking** — `START HERE` tells you which function
  to open first in Ghidra
- **`--explain`** — step-by-step verdict reasoning with score breakdown
  and playbook fail reasons
- **Interactive TUI** — browse chain/ranking/detail/IOCs, annotate inline,
  open in your editor
- **Persistent annotations** (`~/.rpda/annotations.json`) — comments,
  line comments, variable renames, tags, function renames
- **Editor integration** — `.c` round-trip with `$EDITOR`/`a2`/`nano`/`vim`
- **Exports** — `.txt` / `.c` / `.r2` / Ghidra `.py`
- **RE context** — toolchain fingerprint (compiler, PDB path, Rich header),
  entry points, resources (including embedded executables), hashes
  (SHA256, imphash, ssdeep, per-section MD5)

**Dynamic verification (optional, `--dynamic-verify`)**

- Runs native **ELF** binaries under Valgrind (memcheck + callgrind) inside a
  sandbox (bwrap / firejail / docker) and attaches runtime evidence to static
  findings: `CONFIRMED`, `REACHED_CLEAN`, `FUNCTION_REACHED`, `NOT_REACHED`, ...
- **PE files are emulated** (Speakeasy), never executed natively; same states. .NET is `UNSUPPORTED`.
- Never changes the static score; safety gates for suspicious samples.
- Dedicated **VULNERABILITY ASSESSMENT** section (report + TUI) says how each finding was verified.
- See [docs/DYNAMIC_ANALYSIS.md](docs/DYNAMIC_ANALYSIS.md).

**Artifacts**

- `<name>_<sha12>/resume-N.txt` — executive summary, top findings,
  family, IOCs, decrypted strings, attack chain, `START HERE`
- `<name>_<sha12>/analysis-N.json` / `.txt` — full structured + human
  report (with `TOOLCHAIN FINGERPRINT`, `ENTRY POINTS`, `RESOURCES`,
  `HASHES`, `ATTACK CHAIN`, `WHY THIS VERDICT?`, `START HERE`)
- `--tui` — interactive explorer (includes a formatted **RESUME** tab with the full report and a **VULNERABILITIES** tab)
- `--dynamic-verify` — runtime evidence per finding: Valgrind (ELF) or emulation (PE)
- `--explain` — reasoning chain
- `--gen-harnesses` — C fuzzing harness per high-confidence finding
- `--gen-yara` — YARA rule with `meta` populated from threat signals
- `--ghidra` — Ghidra Python script with bookmarks
- `--compare` — delta vs a previous analysis
- `--batch` — analyze a directory, produce consolidated family clusters
- `tools/corpus.py` — regression runner over a local corpus of known binaries (see `corpus/README.md`)
- `-L` (optional) — LLM verify + audit, with literal-snippet grounding

---

## Install

Requires **Radare2** in `$PATH` and **Python 3.9+**.

```bash
# Radare2
sudo apt install radare2            # Debian/Ubuntu
# brew install radare2              # macOS
# sudo pacman -S radare2            # Arch

# Base optional decompiler
r2pm init
r2pm -ci r2dec

# RPDA
git clone https://github.com/lucasplaygaemes/rpda
cd rpda
pip install r2pipe pyyaml textual
```

`textual` is optional — only needed for the interactive TUI (`--tui`).
Without it, everything else works.

For r2ghidra (Ghidra decompiler integration) plus the YAML/TUI extras, use
`./install.sh --full`. RPDA invokes its `pdg` command on native functions when
available; it does not require the Ghidra desktop application. .NET method
enumeration and CIL decoding use RPDA's `dnfile`/`dncil` path instead.

For full installation guide see [INSTALL.md](INSTALL.md).

## Usage

The main syntax is simple:

```bash
python rpda.py <program_name>
```

Or, for the interactive explorer:

```bash
python rpda.py --tui <program_name>
```

Or, for step-by-step verdict reasoning:

```bash
python rpda.py --explain <program_name>
```

For a comprehensive guide see [USAGE.md](USAGE.md).

The output file is massive, and can be confusing at first. It's highly
recommended you read [OUTPUT.md](OUTPUT.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
