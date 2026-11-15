# Installation
RPDA runs on **Linux**, **macOS**, and **Windows via WSL2**. Native
Windows is not supported because Radare2 integration relies on POSIX
pipes.

Requirements:

| Component          | Version           | Required?                        |
| ------------------ | ----------------- | -------------------------------- |
| Radare2            | ≥ 5.0             | Yes                              |
| Python             | ≥ 3.9             | Yes                              |
| `r2pipe`           | ≥ 5.0             | Recommended                      |
| `pyyaml`           | ≥ 6.0             | Optional (YAML rules and sigs)   |
| `textual`          | ≥ 0.50            | Optional (TUI only)              |
| r2ghidra           | latest            | Optional (better decompilation)  |
| r2dec              | latest            | Optional (better decompilation)  |
| Local LLM endpoint | OpenAI-compatible | Optional (`-L` mode)             |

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

## 2. Decompiler plugins (recommended)

RPDA uses a decompiler chain: **Ghidra → r2dec → pdc → pdf**. Without
the plugins, it falls back to `pdc` and `pdf`.

```bash
r2pm init
r2pm -ci r2ghidra r2dec
```

Verify:

```bash
r2 -q0 -c 'Lc~pdg' /bin/ls
r2 -q0 -c 'Lc~pdd' /bin/ls
```

---

## 3. Python dependencies

```bash
pip install r2pipe pyyaml

# Optional — for the interactive TUI:
pip install textual
```

- `r2pipe` is recommended. If missing, RPDA uses bundled `r2mini.py`.
- `pyyaml` is only needed for `--rules DIR` with YAML files, or for
  YAML signature files. JSON always works.
- `textual` is only needed for `--tui`. Without it, the CLI still works.

### Verify

```bash
python -c "import r2pipe; print('r2pipe OK')"
python -c "import yaml; print('pyyaml OK')"
python -c "import textual; print('textual OK')"   # optional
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
RUN r2pm init && r2pm -ci r2ghidra r2dec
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
pip install --upgrade r2pipe pyyaml textual
```

If you used the source install of Radare2:

```bash
cd /path/to/radare2 && git pull && sys/install.sh
r2pm -U r2ghidra r2dec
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
4. `r2 -q0 -c 'Lc' /bin/ls | grep pdg` shows the Ghidra plugin (optional)

If all four pass, the install is healthy.
