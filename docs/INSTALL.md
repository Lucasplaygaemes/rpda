# Installation
RPDA runs on **Linux**, **macOS**, and **Windows via WSL2**. Native
Windows is not supported because Radare2 integration relies on POSIX
pipes.

Requirements:

| Component          | Version           | Required?                        |
| ------------------ | ----------------- | -------------------------------- |
| Radare2            | ≥ 5.0             | Yes                                        |
| Python             | ≥ 3.9             | Yes                                        |
| `r2pipe`           | ≥ 1.5.0            | Recommended                                |
| `dnfile`           | ≥ 0.18            | Required for .NET metadata                 |
| `dncil`            | ≥ 1.0.2            | Required for .NET CIL analysis             |
| `pyyaml`           | ≥ 6.0             | Optional (YAML rules and signatures)       |
| `textual`          | ≥ 0.50            | Optional (TUI only)                         |
| r2ghidra           | latest            | Optional; installed by `install.sh --full` |
| r2dec              | latest            | Optional (installed by the base installer) |
| Local LLM endpoint | OpenAI-compatible | Optional (`-L` mode)                        |
| `valgrind`         | ≥ 3.18            | Optional (`--dynamic-verify`, ELF only)     |
| `speakeasy-emulator` | latest        | Optional (`--dynamic-verify` on PE files)    |
| `bubblewrap` / `firejail` / `docker` | any | Optional sandbox for `--dynamic-verify` (at least one recommended) |
| `wine` (+ `wine32` on Debian/Ubuntu) | any | Optional (`--dynamic-wine`, real execution of PE files; bubblewrap required) |
| `xvfb` + `xauth` | any | Optional (headless display for the Wine backend) |
| `Xephyr` | any | Optional (`--dynamic-wine-gui`, interactive Wine window; needs a graphical session) |
| `autoit-ripper` | latest | Optional (extracts the script of AutoIt-compiled executables) |

---

## Quick setup (Linux)

After cloning the repository, run:

```bash
./install.sh
```

The script supports Debian/Ubuntu, Fedora, and Arch-based distributions. It
asks before installing system packages, builds the current Radare2 from
source into `/usr/local` (the distribution package is left installed), creates
a project-local `.venv`, installs the Python requirements, and installs r2dec.
Run it as a regular user, not with `sudo`; it requests elevation only when
needed. To also install the optional YAML and TUI dependencies plus the
r2ghidra plugin, run:

```bash
./install.sh --full
```

If the base installation is already complete, add the Python extras without
rerunning system setup:

```bash
./.venv/bin/python -m pip install pyyaml textual
```

`--full` installs **everything RPDA can use**:

| Category | Installed |
| --- | --- |
| System (apt/dnf/pacman) | `valgrind`, `bubblewrap`, `gdb`, `wine`, `xvfb`, `xauth`, `Xephyr`, `libfuzzy` + Python headers (for ssdeep) |
| Python (`requirements-full.txt`) | `PyYAML`, `textual`, `psutil` |
| Python, best-effort (`requirements-optional.txt`) | `speakeasy-emulator` (PE emulation), `autoit-ripper` (AutoIt scripts), `ssdeep` (a failed build only disables that feature) |
| Radare2 plugins | `r2ghidra`, `r2dec` |

At the end it prints a verification table (radare2, r2dec/r2ghidra, valgrind, bwrap and whether bwrap can
really sandbox, r2pipe, dnfile/dncil, PyYAML, textual, psutil, speakeasy, wine, xvfb-run + xauth, Xephyr, autoit-ripper, ssdeep).
On Debian/Ubuntu, 32-bit programs also need `sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine32`
(the installer prints this hint). On Ubuntu 24.04+ AppArmor may
block bwrap's user namespaces; the installer prints the sysctl to allow it but never changes it for you.
Docker (optional sandbox) is not installed automatically.

The local LLM endpoint is not installed by either mode; configure one
separately if you want to use `-L`. Full mode installs r2ghidra for the
Radare2 version built by the installer; it does not install the separate
Ghidra desktop application.

### Dynamic verification prerequisites (optional)

```bash
sudo apt install valgrind bubblewrap     # firejail or docker also work
```

Without a sandbox, `--dynamic-verify` refuses to run unless you pass
`--dynamic-unsafe`. For docker, build/pull an image that contains valgrind and
pass `--dynamic-image NAME`. Linux only. For Windows PE emulation: `pip install speakeasy-emulator`.
See `docs/DYNAMIC_ANALYSIS.md`.

For the **Wine backend** (`--dynamic-wine`, real execution of PE files inside bubblewrap):

```bash
sudo apt install wine xvfb xauth bubblewrap          # + wine32 for 32-bit programs (see above)
sudo apt install xserver-xephyr                      # only for --dynamic-wine-gui (interactive window)
pip install autoit-ripper                            # optional: AutoIt script extraction
```

Wine problems are almost always environmental. If the report says Wine is broken, or shows no calls: stop old Wine
processes (`pkill wineserver`), make sure only one Wine installation is first in `PATH` (check with
`which -a wine wineserver`; set `RPDA_WINE=/usr/bin/wine` to force one) and that `wine32` is installed.
Always run rpda inside its virtual environment (`./rpda`, or `source .venv/bin/activate`): outside it
`r2pipe` and `speakeasy` are missing and the emulation silently disappears.

### Running the test suite

From the repository root (not from inside `tests/`):

```bash
python -m unittest discover -s tests -t .
```

`dnfile` and `dncil` are needed for the .NET tests; tests that need
valgrind+gcc are skipped when those are missing.

---

## 1. Radare2

### Debian / Ubuntu (source — recommended)

```bash
git clone --depth 1 https://github.com/radareorg/radare2
cd radare2
sys/install.sh
```

Or:

```bash
sudo apt install radare2
```

### Arch / Fedora / macOS

```bash
sudo pacman -S radare2
sudo dnf install radare2
brew install radare2
```

### Verify

```bash
r2 -v
# radare2 5.x.y ...
```

---

## 2. Ghidra decompiler plugin (optional; full mode)

RPDA can use **[r2ghidra](https://github.com/radareorg/r2ghidra)**, Radare2's
integration of the native Ghidra decompiler. This is a Radare2 plugin, not the
Ghidra desktop application:
the upstream implementation contains the decompiler component written in C++
and does not require installing or launching the full Ghidra GUI. The plugin
adds the `pdg` command (and related commands such as `pdgj`).

At startup RPDA asks Radare2 for its available decompilers (`LD`). If `pdg`
is present, RPDA puts it first in its decompiler chain, followed by `pdd`
(r2dec), then Radare2's built-in `pdc` and raw `pdf`. For a native function,
RPDA seeks to its address and tries that chain until a decompiler returns
usable output. The selected decompiler is recorded with the function analysis.
For AST-assisted analysis it similarly tries `pdgj`, `pddj`, then `pdcj`.
Thus, r2ghidra improves native pseudocode and can provide structured output;
it does not replace Radare2's function discovery, call graph, or RPDA's
vulnerability/risk scoring.

The managed .NET path is separate: RPDA uses `dnfile` and `dncil` to enumerate
CLR methods, decode CIL, and find the managed entry point. Installing
r2ghidra is not required for that method enumeration or CIL decoding.

The base installer installs r2dec only. To install r2ghidra together with the
optional YAML/TUI features, use:

```bash
./install.sh --full
```

The installer builds Radare2 first, then uses its matching `r2pm` to build and
install the plugin and its Sleigh language data. The build uses system
development tools (C/C++ compiler, `pkg-config`, and a supported build tool),
which the Linux installer provisions. To add the plugin manually to an
existing matching Radare2 installation:

```bash
r2pm -U
r2pm -ci r2ghidra
```

Verify plugin discovery and decompilation:

```bash
r2 -q -e bin.cache=true -c 'LD' /bin/ls
r2 -q -e bin.cache=true -c 'pdg?' /bin/ls
```

Some distribution packages ship an older `r2pm` that cannot parse the current
plugin database. If you see shell syntax errors or `R2PM_PLATFORMS: not found`,
install the current Radare2 from source as described above, then retry.

---

## 3. Python dependencies

After cloning RPDA (section 4), run these commands from the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

# Optional — for YAML rules/signatures:
.venv/bin/python -m pip install pyyaml

# Optional — for the interactive TUI:
.venv/bin/python -m pip install textual
```

- `r2pipe` is recommended. If missing, RPDA uses bundled `r2mini.py`.
- `r2ghidra` is optional and is installed only by `./install.sh --full`;
  without it, RPDA falls back to r2dec, then built-in `pdc`/`pdf`.
- `pyyaml` is only needed for `--rules DIR` with YAML files, or for
  YAML signature files. JSON always works.
- `textual` is only needed for `--tui`. Without it, the CLI still works.

### Verify

```bash
.venv/bin/python -c "import r2pipe; print('r2pipe OK')"
.venv/bin/python -c "import yaml; print('pyyaml OK')"
.venv/bin/python -c "import textual; print('textual OK')"   # optional
```

---

## 4. Getting RPDA

```bash
git clone https://github.com/lucasplaygaemes/rpda
cd rpda
```

Expected layout after cloning:

```
rpda/
├── rpda.py                      # main entry point
├── llm_verify.py                # required only for -L / --llm
├── r2mini.py                    # fallback when r2pipe is missing
├── README.md
├── docs/
│   ├── INSTALL.md               (this file)
│   ├── USAGE.md
│   ├── ARCHITECTURE.md
│   ├── OUTPUT.md
│   └── GUIDE.md
├── tools/
│   └── corpus.py                # corpus regression runner
├── tests/                       # python -m unittest discover -s tests -t .
├── signatures/
│   ├── malware_families.yaml    # 37+ families with artifacts
│   ├── malware_families.json
│   ├── behavioral_patterns.yaml
│   └── behavioral_patterns.json
├── rules/                       # optional: user rules and playbooks
│   ├── custom.yaml
│   └── playbooks.yaml
└── src/
    ├── __init__.py
    ├── analyzer.py              # orchestrator (ReverseEngineerAnalyzer)
    ├── annotations.py           # persistent annotations
    ├── batch.py                 # batch mode
    ├── chain.py                 # attack chain narrative
    ├── cli.py                   # argparse entry
    ├── config.py                # logging + ~/.rpda/config.json
    ├── constants.py             # sinks, patterns, playbooks
    ├── decrypt.py               # auto-decrypt
    ├── dynamic.py               # dynamic verification (Valgrind, sandboxed) + backend choice
    ├── dynamic_emu.py           # PE emulation backend (Speakeasy worker + parsers)
    ├── dynamic_wine.py          # sandboxed Wine backend (relay parser, GUI helpers)
    ├── embedded.py              # embedded script extraction + analysis (AutoIt)
    ├── crossref.py              # static x script x emulation x wine table
    ├── vulnreport.py            # VULNERABILITY ASSESSMENT section
    ├── mdformat.py              # report text -> Markdown (TUI RESUME)
    ├── explain.py               # --explain mode
    ├── models.py                # dataclasses
    ├── pe.py                    # pure-Python PE parser
    ├── radare.py                # Radare2 interface
    ├── ranking.py               # function interest ranking
    ├── re_context.py            # toolchain/entrypoints/resources/hashes
    ├── reporting.py             # text + JSON reports
    ├── rules.py                 # rules + playbooks
    ├── signatures.py            # SignatureDB loader
    ├── storage.py               # SQLite history
    ├── threat.py                # threat classification
    ├── tui.py                   # Textual interactive UI
    └── vulnerabilities.py       # taint + sink analysis
```

### Sanity check

```bash
python rpda.py --help
```

### First run on a benign binary

```bash
python rpda.py /bin/ls -o ./test_out
```

Expected outcome:

- `test_out/ls_<sha12>/resume-N.txt` with no findings above threshold
- Verdict `NORMAL` or `PACKED_PROGRAM`
- `test_out/ls_<sha12>/analysis-N.json` valid

---

## 5. Configuration file (optional)

Create `~/.rpda/config.json` to set persistent preferences:

```json
{
  "editor": "/caminho/completo/para/seu-editor",
  "editor_args": []
}
```

- `editor` — external editor for the TUI `O` action
- `editor_args` — extra flags passed to the editor
- Override with `--editor /path/to/editor` or `RPDA_EDITOR` env var

---

## 6. Local data directory

`~/.rpda/` is created on first use and contains:

| Path                       | Contents                                            |
| -------------------------- | --------------------------------------------------- |
| `~/.rpda/config.json`      | User preferences (editor, editor_args)              |
| `~/.rpda/db.sqlite`        | History, IOCs, FTS5 string index                    |
| `~/.rpda/reports/*.json`   | Per-binary reports (from `--save`)                  |
| `~/.rpda/annotations.json` | Analyst annotations (comments, names, tags, vars)   |
| `~/.rpda/emu_report.json`  | Raw Speakeasy report of the last emulation          |
| `~/.rpda/emu_deep.json`    | Raw data of the last emulation deep pass            |
| `~/.rpda/wine_last.log`    | First 20 MB of the last Wine relay log              |
| `~/.rpda/embedded/<sha16>/`| Scripts extracted from embedded-script executables  |

Nothing else outside `~/.rpda/` and the analysis output directory is
modified.

---

## 7. LLM setup (optional, for `-L`)

RPDA talks to any OpenAI-compatible `/v1/chat/completions` endpoint.

### Colibri (recommended)

```bash
COLI_MODEL="/path/to/Qwen3-Coder-30B-A3B-colibri-int4" \
COLI_API_KEY="any-non-empty-string" \
COLI_TURBO=2 RAM_GB=20 \
./coli serve --host 127.0.0.1 --port 8000 \
  --model-id qwen3-colibri --ctx 16384 --cap 0
```

Then run RPDA with `-L`.

### Ollama

```bash
ollama pull qwen2.5-coder:14b
ollama serve
```

```bash
python rpda.py -L \
  --llm-url http://127.0.0.1:11434/v1 \
  --llm-model qwen2.5-coder:14b \
  --llm-api-key ollama \
  /path/to/binary
```

### llama.cpp server

```bash
./llama-server -m qwen2.5-coder-14b.gguf \
  --host 127.0.0.1 --port 8000 \
  --ctx-size 16384 -a qwen-local
```

```bash
python rpda.py -L \
  --llm-url http://127.0.0.1:8000/v1 \
  --llm-model qwen-local \
  /path/to/binary
```

### Notes

- **Context window**: 16K is comfortable. Pass `--llm-max-lines 200` for
  8K models.
- **Speed**: int4 quantized models run at 5–15 tok/s. A full `-L` run on
  10 findings can take several minutes.
- **Tool calling**: model must support OpenAI-style `tools`/`tool_calls`.
  Pass `--llm-no-tools` otherwise.
- **No cloud**: RPDA never sends data anywhere except the URL you
  configure. For malware analysis, always use a local endpoint.

---

## 8. Environment variables (optional)

```bash
# LLM
export RPDA_LLM_URL="http://127.0.0.1:8000/v1"
export RPDA_LLM_MODEL="qwen3-colibri"
export RPDA_LLM_API_KEY="any-non-empty-string"
export RPDA_LLM_TIMEOUT=600
export RPDA_LLM_TOP=10
export RPDA_LLM_MAX_LINES=300

# Editor (TUI)
export RPDA_EDITOR="/caminho/para/a2"

# Wine backend: force a specific wine binary (default: first `wine` in PATH)
export RPDA_WINE="/usr/bin/wine"
```

Precedence: **flags > config file > env vars > defaults** (for editor);
**flags > env vars > defaults** (for LLM).

---

## 9. Docker (optional)

```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y \
    git build-essential python3 python3-pip curl \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/radareorg/radare2 /opt/radare2 \
    && cd /opt/radare2 && sys/install.sh
RUN r2pm init && r2pm -ci r2dec
# Optional full decompiler: RUN r2pm -U && r2pm -ci r2ghidra
COPY . /opt/rpda
WORKDIR /opt/rpda
RUN pip install r2pipe pyyaml textual
ENTRYPOINT ["python", "rpda.py"]
```

```bash
docker build -t rpda .
docker run --rm -v "$PWD/samples:/samples" rpda --batch /samples -o /samples/out
```

For LLM access from the container use `--network host` (Linux) or
`--llm-url http://host.docker.internal:8000/v1` (macOS/Windows).

**Note:** TUI (`--tui`) requires a real TTY. Run with `docker run -it`.

---

## 10. Updating RPDA

```bash
cd rpda
git pull
./.venv/bin/python -m pip install --upgrade -r requirements.txt pyyaml textual
```

If you used the source install of Radare2:

```bash
cd /path/to/radare2 && git pull && sys/install.sh
r2pm -U r2dec
# If r2ghidra was installed (full mode): r2pm -U r2ghidra
```

---

## 11. Uninstall

```bash
rm -rf /path/to/rpda
rm -rf ~/.rpda                # config, DB, annotations, saved reports
cd /path/to/radare2 && sys/uninstall.sh
```

---

## Common install issues

1. `r2 -v` returns a version ≥ 5.0
2. `python rpda.py --help` prints without traceback
3. `python rpda.py /bin/ls -o /tmp/test` produces a subdirectory
4. In full mode, `r2 -q -e bin.cache=true -c 'LD' /bin/ls | grep -Fx pdg`
   shows r2ghidra.

If all four pass, the install is healthy.

### Optional: Mono (.NET dynamic backend)

`apt install mono-runtime xvfb xauth` (add `mono-complete` for WinForms). Override with `RPDA_MONO=/path/to/mono`. Wine for .NET additionally needs wine-mono.
