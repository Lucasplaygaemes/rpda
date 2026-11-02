# RPDA — Reverse Programs Binary Analysis

**Static analysis, threat classification, and security auditing for binaries — powered by Radare2, with optional local-LLM verification.**
RPDA is a beginner-friendly, AI-assisted tool for reverse engineering and malware triage. Point it at a binary; get back a navigable map of suspicious functions, behavioral families, decrypted strings, IOCs, and ready-to-use YARA rules — in a few minutes. Meant to be used **before** IDA/Ghidra/radare2, so you know where to point the heavy tools.
No cloud. No data leaves your machine (LLM is local, via any
OpenAI-compatible endpoint: Colibri, Ollama, llama.cpp, vLLM).

## What it gives you

**Static analysis**

- Multi-decompiler chain (Ghidra `pdg` → r2dec `pdd` → `pdc` → `pdf`) with
  cross-agreement validation
- Intra- + 1-level interprocedural taint tracking
- Semantic sink analysis (buffer sizes via `afvj`/`afvd`)
- UAF / double-free / format string / overflow detection
- Call graph + reachability filtering

**Threat classification**

- Packer detection (UPX, Themida, VMProtect, …) + entropy + entry-point anomalies
- Crypto fingerprinting (AES, TEA, MD5, SHA256, Base64, ChaCha20)
- IOC extraction (URLs, IPs, domains, mutexes, registry, file paths, hashes)
- MITRE ATT&CK mapping for persistence, anti-debug, injection, shellcode
- Behavioral families via **Playbooks**: RAT, Ransomware, Dropper, Loader,
  Stealer, Coinminer, Backdoor, Rootkit
- Auto-decrypt of XOR-encrypted strings via ESIL emulation

**Artifacts**

- `resume.txt` — executive summary, top findings, family, IOCs, decrypted strings
- `analysis_*.json` / `analysis_*.txt` — full structured + human report
- `--gen-harnesses` — C fuzzing harness per high-confidence finding
- `--gen-yara` — YARA rule with `meta` populated from threat signals
- `--ghidra` — Ghidra Python script with bookmarks
- `--compare` — delta vs a previous analysis
- `--batch` — analyze a directory, produce consolidated family clusters
- `-L` (optional) — LLM verify + audit, with literal-snippet grounding

---

## Install

Requires **Radare2** in `$PATH` and **Python 3.9+**.

```bash
# Radare2
sudo apt install radare2            # Debian/Ubuntu
# brew install radare2              # macOS
# sudo pacman -S radare2            # Arch
# Decompiler plugins (recommended — better output quality)
r2pm init
r2pm -ci r2ghidra r2dec
# RPDA
git clone https://github.com/lucasplaygaemes/rpda
cd rpda
pip install r2pipe pyyaml
```

To see the full installation guide go to [INSTALL.md](/docs/.INSTALL.md)

## Usage

The main syntax is pretty simple.

```
python rdpa.py _program_name_
```

And there you go! For a more detailed and comprehensive guide go to [USAGE.](/docs/USAGE.MD).

The output file is massive, and can be confusing at first, It's highly recommendable you go check the [GUIDE.md](/docs/GUIDE.md) file.
