# Installation

RPDA runs on **Linux**, **macOS**, and **Windows via WSL2**. Native Windows is not supported because Radare2 integration relies on POSIX pipes.

Requirements:

| Component          | Version           | Required?                       |
| ------------------ | ----------------- | ------------------------------- |
| Radare2            | ≥ 5.0             | Yes                             |
| Python             | ≥ 3.9             | Yes                             |
| `r2pipe`           | ≥ 5.0             | Recommended                     |
| `pyyaml`           | ≥ 6.0             | Optional (YAML rules only)      |
| r2ghidra           | latest            | Optional (better decompilation) |
| r2dec              | latest            | Optional (better decompilation) |
| Local LLM endpoint | OpenAI-compatible | Optional (`-L` mode)            |

---

## 1. Radare2

RPDA shells out to `r2` and expects it in `$PATH`.

### Debian / Ubuntu

The distro package is often outdated. Prefer the official install:

```bash
git clone --depth 1 https://github.com/radareorg/radare2
cd radare2
sys/install.sh
```

Or, if you're fine with a possibly-older version:

```bash
sudo apt install radare2
```

### Arch Linux

```bash
sudo pacman -S radare2
```

### Fedora / RHEL

```bash
sudo dnf install radare2
```

### macOS

```bash
brew install radare2
```

### From source (any OS)

```bash
git clone --depth 1 https://github.com/radareorg/radare2
cd radare2
sys/install.sh
```

### Verify

```bash
r2 -v
# radare2 5.x.y ...
```

---

## 2. Decompiler plugins (recommended)

RPDA uses a decompiler chain: **Ghidra → r2dec → pdc → pdf**. Without the plugins, it falls back to `pdc` (pseudo-C) and `pdf` (disassembly). It still works — you just lose: - cross-decompiler agreement validation - the richer pseudo-C output that makes LLM prompts more useful - better taint/sink detection (some patterns are clearer in Ghidra output)

### Install via r2pm

```bash
r2pm init
r2pm -ci r2ghidra r2dec
```

### Verify

```bash
# Should not print "command not found"
r2 -q0 -c 'Lc~pdg' /bin/ls
r2 -q0 -c 'Lc~pdd' /bin/ls
```

If they print nothing, the plugin is missing and RPDA will skip that step in
the chain.

### Optional but nice

```bash
r2pm -ci r2pipe          # better r2 scripting
r2pm -ci r2ghidra-dec    # extra Ghidra features (may not exist on all builds)
```

---

## 3. Python dependencies

```bash
pip install r2pipe pyyaml
```

- `r2pipe` is recommended. If it is missing, RPDA automatically uses the
  bundled `r2mini.py` (minimal internal wrapper that implements Radare2's
  `-q0` pipe protocol). Behavior is identical for RPDA's use case; only
  performance may differ slightly on huge binaries.
- `pyyaml` is only needed if you use `--rules DIR` with YAML files. JSON
  rules work without it.

### Verify

```bash
python -c "import r2pipe; print('r2pipe OK')"
python -c "import yaml; print('pyyaml OK')"   # optional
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
├── rpda.py          # main entry point
├── llm_verify.py    # required only for -L / --llm
├── r2mini.py        # fallback when r2pipe is missing
├── README.md
├── docs/
│   ├── INSTALL.md   (this file)
│   ├── USAGE.md
│   ├── ARCHITECTURE.md
│   └── OUTPUT.md
└── rules/           # optional: user rules and playbooks
    ├── custom.yaml
    └── playbooks.yaml
```

### Sanity check

```bash
python rpda.py --help
```

If you see the full help text, the install is good.

### First run on a benign binary

```bash
python rpda.py /bin/ls -o ./test_out
```

Expected outcome on a normal `/bin/ls`:

- `resume.txt` with **no findings above threshold** (or very few low-severity ones)
- threat verdict: `NORMAL` or `PACKED_PROGRAM` (the latter only if `/bin/ls` is UPX-packed on your distro — rare)
- `analysis_*.json` present and valid
  If that works, RPDA is installed correctly.

---

## 5. LLM setup (optional, for `-L`)

RPDA talks to any **OpenAI-compatible** `/v1/chat/completions` endpoint.
The project was developed and tested against **Colibri** running
**Qwen3-Coder-30B-A3B-int4**, but Ollama, llama.cpp server, and vLLM all
work.
If you do not need LLM verification, skip this section entirely — RPDA
works fully without it.

### Option A — Colibri (recommended)

Download Colibri and a compatible GGUF/int4 model. Then launch:

```bash
COLI_MODEL="/path/to/Qwen3-Coder-30B-A3B-colibri-int4" \
COLI_API_KEY="any-non-empty-string" \
COLI_TURBO=2 \
RAM_GB=20 \
./coli serve --host 127.0.0.1 --port 8000 \
  --model-id qwen3-colibri --ctx 16384 --cap 0
```

Verify:

```bash
curl -s http://127.0.0.1:8000/v1/models | head
```

You should see a JSON with `"id": "qwen3-colibri"` (or whatever `--model-id`
you set).
Then run RPDA with:

```bash
python rpda.py -L /path/to/binary
```

Or override the model / URL:

```bash
python rpda.py -L \
  --llm-url http://127.0.0.1:8000/v1 \
  --llm-model qwen3-colibri \
  --llm-api-key any-non-empty-string \
  /path/to/binary
```

### Option B — Ollama

```bash
ollama pull qwen2.5-coder:14b
ollama serve
```

Then:

```bash
python rpda.py -L \
  --llm-url http://127.0.0.1:11434/v1 \
  --llm-model qwen2.5-coder:14b \
  --llm-api-key ollama \
  /path/to/binary
```

### Option C — llama.cpp server

```bash
./llama-server -m qwen2.5-coder-14b.gguf \
  --host 127.0.0.1 --port 8000 \
  --ctx-size 16384 -a qwen-local
```

Then:

```bash
python rpda.py -L \
  --llm-url http://127.0.0.1:8000/v1 \
  --llm-model qwen-local \
  /path/to/binary
```

### Notes on local LLMs

- **Context window**: 16K is comfortable. If your model supports less
  (8K), pass `--llm-max-lines 200` or lower.
- **Speed**: int4 quantized models run at 5–15 tok/s on consumer hardware.
  A full `-L` run on 10 findings can take several minutes. This is expected.
- **Tool calling**: model must support OpenAI-style `tools` /
  `tool_calls`. Qwen2.5/3-Coder do. Smaller models often don't — pass
  `--llm-no-tools` in that case.
- **No cloud**: RPDA never sends data anywhere except the URL you configure.
  For malware analysis, always use a local endpoint.

---

## 6. Environment variables (optional)

RPDA reads these to avoid re-typing flags:

```bash
export RPDA_LLM_URL="http://127.0.0.1:8000/v1"
export RPDA_LLM_MODEL="qwen3-colibri"
export RPDA_LLM_API_KEY="any-non-empty-string"
export RPDA_LLM_TIMEOUT=600
export RPDA_LLM_TOP=10
export RPDA_LLM_MAX_LINES=300
```

Precedence: **flags > env vars > defaults**.
---

## 7. Docker (optional, community-maintained)

A Dockerfile is not shipped yet. If you want a reproducible environment:

```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y \
    git build-essential python3 python3-pip curl \
    && rm -rf /var/lib/apt/lists/*
# Radare2 from source
RUN git clone --depth 1 https://github.com/radareorg/radare2 /opt/radare2 \
    && cd /opt/radare2 && sys/install.sh
# Decompilers
RUN r2pm init && r2pm -ci r2ghidra r2dec
# RPDA
COPY . /opt/rpda
WORKDIR /opt/rpda
RUN pip install r2pipe pyyaml
ENTRYPOINT ["python", "rpda.py"]
```

Then:

```bash
docker build -t rpda .
docker run --rm -v "$PWD/samples:/samples" rpda --batch /samples -o /samples/out
```

For LLM access from the container, use `--network host` (Linux) or
`--llm-url http://host.docker.internal:8000/v1` (macOS/Windows).
---

## 8. Updating RPDA

```bash
cd rpda
git pull
pip install --upgrade r2pipe pyyaml
```

If you used the source install of Radare2:

```bash
cd /path/to/radare2
git pull
sys/install.sh
r2pm -U r2ghidra r2dec
```

---

## 9. Uninstall

```bash
# RPDA itself is a directory — just delete it
rm -rf /path/to/rpda
# Radare2 (source install)
cd /path/to/radare2 && sys/uninstall.sh
# Radare2 (package install)
sudo apt remove radare2       # or pacman -R / brew uninstall
```

Nothing outside the RPDA directory and Radare2's install prefix is
modified.
---

## Common install issues

If something doesn't work after install, check:

1. `r2 -v` returns a version ≥ 5.0
2. `python rpda.py --help` prints without traceback
3. `python rpda.py /bin/ls -o /tmp/test` produces `resume.txt`
4. `r2 -q0 -c 'Lc' /bin/ls | grep pdg` shows the Ghidra plugin (optional)
   If all four pass, the install is healthy.
