"""Convert the plain-text rpda report into readable Markdown (for the TUI
RESUME tab). Same content, structured: banners -> headings, 'Key: value'
-> bold keys, indentation -> nested bullets, findings -> numbered items.
Never drops a line."""
import re
from typing import List

_BAN = re.compile(r"^[=\-]{8,}\s*$")
_KV = re.compile(r"^(\s*)([A-Za-z][A-Za-z0-9 /_()\-\.]{0,34}?)\s*:\s+(\S.*)$")
_NUM = re.compile(r"^(\s*)(\d+)\.\s+(.*)$")
_STATUS = re.compile(r"\b(CONFIRMED|ERROR_OTHER|REACHED_CLEAN|FUNCTION_REACHED|NOT_REACHED|NOT_RUN|UNSUPPORTED)\b")
_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|~])")


def esc(t: str) -> str:
    return _SPECIAL.sub(r"\\\1", t)


def _emph(t: str) -> str:
    parts = _STATUS.split(t)       # odd indexes are status words
    out = []
    for k, part in enumerate(parts):
        out.append(f"**{part}**" if k % 2 else esc(part))
    r = "".join(out)
    return re.sub(r"\\\[(\d+(?:\.\d+)?)\\\]", r"**[\1]**", r)


def report_to_markdown(text: str) -> str:
    lines = text.splitlines()
    out: List[str] = []
    i, n = 0, len(lines)
    while i < n:
        ln = lines[i]
        stripped = ln.strip()
        nxt = lines[i + 1] if i + 1 < n else ""
        # banner: ====\nTITLE\n====
        if _BAN.match(ln) and ln.strip()[0] == "=" and i + 2 < n and _BAN.match(lines[i + 2]) \
                and lines[i + 1].strip():
            out += ["", f"## {esc(lines[i + 1].strip())}", ""]
            i += 3
            continue
        if _BAN.match(ln):          # stray rule
            out.append("")
            i += 1
            continue
        # title followed by dashes
        if stripped and _BAN.match(nxt) and nxt.strip()[0] == "-" and not ln.startswith(" "):
            out += ["", f"### {esc(stripped.rstrip(':'))}", ""]
            i += 2
            continue
        if not stripped:
            out.append("")
            i += 1
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        depth = min(indent // 2, 6)
        pad = "  " * max(depth - 1, 0) if depth else ""
        m = _NUM.match(ln)
        if m and indent <= 4:
            out.append(f"{pad}**{m.group(2)}.** {_emph(m.group(3))}")
            i += 1
            continue
        body = stripped
        if body.startswith(("- ", "* ")):
            body = body[2:]
        m = _KV.match(ln)
        if m and not body.startswith(("http", "0x")):
            key, val = m.group(2).strip(), m.group(3)
            out.append(f"{pad}- **{esc(key)}**: {_emph(val)}")
        else:
            out.append(f"{pad}- {_emph(body)}")
        i += 1
    return "\n".join(out).strip() + "\n"
