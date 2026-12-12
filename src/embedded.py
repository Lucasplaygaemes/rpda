"""Embedded-script detection, extraction and static analysis (AutoIt first).

Compiled AutoIt programs are a generic interpreter (large import table: process, registry,
network, injection APIs) plus the script as an appended payload. Judging the program by the
interpreter's imports misleads; the behaviour lives in the script. This module finds the
payload, extracts it with `autoit-ripper` when installed, and analyses the recovered source.

Never raises: every failure becomes a note in the returned dict.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

# Known AutoIt3 compiled-script markers.
_AU3_GUID = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")
_AU3_SIGS = (b"AU3!EA06", b"AU3!EA05", b"AU3!EA04")

INTERPRETER_NOTE = (
    "Imported capability evidence in this report describes the AutoIt interpreter runtime, "
    "not necessarily the program's own behaviour. Judge behaviour from the embedded script "
    "(see the EMBEDDED SCRIPT section and the cross-reference table).")


# --------------------------------------------------------------- detection
def detect(data: bytes) -> Optional[Dict]:
    """Signature scan. Returns {'kind','version','offset'} or None."""
    off = data.find(_AU3_GUID)
    ver = ""
    for sig in _AU3_SIGS:
        i = data.find(sig)
        if i != -1:
            ver = sig[4:].decode()
            off = i if off == -1 else min(off, i)
            break
    if off == -1:
        return None
    return {"kind": "autoit", "version": ver or "unknown", "offset": off}


# -------------------------------------------------------------- extraction
def _to_text(x) -> str:
    if isinstance(x, bytes):
        for enc in ("utf-8-sig", "utf-16", "latin-1"):
            try:
                return x.decode(enc)
            except (UnicodeDecodeError, UnicodeError):
                continue
    return str(x)


def _normalize_ripper_result(res) -> List[Tuple[str, str]]:
    """autoit-ripper's Python API differs between versions; accept the plausible shapes:
    bytes/str, (name, data), list of those, or (version, [(name, data), ...])."""
    out: List[Tuple[str, str]] = []

    def walk(x, name="script.au3"):
        if x is None:
            return
        if isinstance(x, (bytes, bytearray)):
            out.append((name, _to_text(bytes(x))))
        elif isinstance(x, str):
            out.append((name, x))
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, str(k))
        elif isinstance(x, (list, tuple)):
            if len(x) == 2 and isinstance(x[0], str) and isinstance(x[1], (bytes, bytearray, str)):
                walk(x[1], x[0])
            elif len(x) == 2 and isinstance(x[0], str) and isinstance(x[1], (list, tuple, dict)):
                walk(x[1], name)             # (version/label, payload): the label is not a script
            else:
                for i, v in enumerate(x):
                    walk(v, f"script{i}.au3" if name == "script.au3" else name)

    walk(res)
    # keep non-empty text only
    return [(n, t) for n, t in out if t and t.strip()]


def extract_autoit(path: str, data: bytes, timeout: int = 60) -> Tuple[List[Tuple[str, str]], str]:
    """Return ([(name, text)], note). Tries the Python API, then the CLI."""
    try:
        import autoit_ripper  # type: ignore
    except Exception:
        autoit_ripper = None
    notes: List[str] = []
    if autoit_ripper is not None:
        try:
            fn = getattr(autoit_ripper, "extract", None)
            if fn is not None:
                try:
                    res = fn(data=data)
                except TypeError:
                    res = fn(data)
                scripts = _normalize_ripper_result(res)
                if scripts:
                    return scripts, "extracted with autoit-ripper (Python API)"
                notes.append("autoit-ripper API returned nothing")
        except Exception as e:
            notes.append(f"autoit-ripper API failed: {type(e).__name__}: {e}")
    exe = shutil.which("autoit-ripper")
    if exe:
        outdir = tempfile.mkdtemp(prefix="rpda_au3_")
        try:
            subprocess.run([exe, path, outdir], capture_output=True, timeout=timeout)
            scripts = []
            for root, _d, files in os.walk(outdir):
                for fn_ in sorted(files):
                    with open(os.path.join(root, fn_), "rb") as fh:
                        blob = fh.read(8 << 20)
                    t = _to_text(blob)
                    if t.strip() and (fn_.lower().endswith((".au3", ".txt", ".a3x")) or "\x00" not in t[:512]):
                        scripts.append((fn_, t))
            if scripts:
                return scripts, "extracted with autoit-ripper (CLI)"
            notes.append("autoit-ripper CLI produced no text files")
        except Exception as e:
            notes.append(f"autoit-ripper CLI failed: {type(e).__name__}: {e}")
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
    if autoit_ripper is None and not exe:
        return [], "autoit-ripper not installed (pip install autoit-ripper); script not extracted"
    return [], "; ".join(notes) or "script not extracted"


# ---------------------------------------------------------------- analysis
# (id, severity, title, regex over script text, families touched in the cross-reference)
_RULES: List[Tuple[str, str, str, str, Tuple[str, ...]]] = [
    ("DLL_INJECTION", "high", "DllCall to process-injection primitives",
     r"WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|NtMapViewOfSection|QueueUserAPC|"
     r"SetThreadContext|NtUnmapViewOfSection|RtlCreateUserThread", ("INJECTION",)),
    ("DOWNLOAD", "high", "Downloads from the network (InetGet/InetRead/HTTP)",
     r"\bInetGet\w*\(|\bInetRead\(|_INetGetSource|URLDownloadToFile|WinHttp\w+|\bHttpSetUserAgent",
     ("NETWORK",)),
    ("SOCKETS", "medium", "Raw TCP/UDP sockets", r"\b(TCP|UDP)(Startup|Connect|Listen|Send|Recv)\b",
     ("NETWORK",)),
    ("PERSISTENCE", "high", "Persistence (Run keys, startup shortcut, scheduled task/service)",
     r"RegWrite\s*\([^)]*\\(Run|RunOnce|Winlogon|Services)\b|FileCreateShortcut\s*\([^)]*Startup|"
     r"schtasks|\bsc\s+create\b|_Service_Create", ("PERSISTENCE", "REGISTRY")),
    ("PROC_EXEC", "medium", "Starts processes (Run/ShellExecute/RunWait)",
     r"\b(Run|RunWait|RunAs|RunAsWait|ShellExecute|ShellExecuteWait|_RunDOS|FileExecute)\s*\(",
     ("PROCESS",)),
    ("DYN_EXEC", "high", "Executes strings as code (Execute/Call with built strings)",
     r"\bExecute\s*\(|\bCall\s*\(\s*[\$\"']", ("LOADER",)),
    ("FILE_DROP", "medium", "Embeds/writes files (FileInstall/FileWrite/FileCopy)",
     r"\bFileInstall\s*\(|\bFileWrite(Line)?\s*\(|\bFileCopy\s*\(|\bFileMove\s*\(", ("FILE_IO",)),
    ("REGISTRY", "low", "Registry access", r"\bReg(Read|Write|Delete|EnumKey|EnumVal)\s*\(", ("REGISTRY",)),
    ("DLLCALL", "low", "Direct DLL/native API calls via DllCall",
     r"\bDllCall\s*\(|\bDllOpen\s*\(|\bDllStructCreate\s*\(", ("LOADER",)),
    ("INPUT_AUTOMATION", "low", "Synthesizes keyboard/mouse input",
     r"\b(MouseClick|MouseClickDrag|MouseMove|Send|ControlSend|ControlClick|MouseDown|MouseUp)\s*\(",
     ("GUI",)),
    ("INPUT_CAPTURE", "high", "Captures input (hooks / key state / hotkeys)",
     r"_IsPressed|SetWindowsHookEx|_WinAPI_SetWindowsHookEx|\bHotKeySet\s*\(", ("GUI",)),
    ("CLIPBOARD", "low", "Reads/writes the clipboard", r"\bClip(Get|Put)\s*\(", ("GUI",)),
    ("SCREEN_CAPTURE", "medium", "Screen capture", r"_ScreenCapture_|\bPixelGetColor\b", ("GUI",)),
    ("ANTI_ANALYSIS", "medium", "Looks for analysis tools / checks environment",
     r"(ProcessExists|WinExists|ProcessList)\s*\([^)]*(wireshark|procmon|procexp|ollydbg|x64dbg|"
     r"idaq|fiddler|vmware|vbox)|@ComputerName|@UserName", ("ANTI_ANALYSIS",)),
    ("CRYPTO", "low", "Crypto / encoding helpers",
     r"_Crypt_\w+|\bStringEncrypt\b|\bBinaryToString\b|\bStringToBinary\b|_Base64", ("LOADER",)),
    ("OBFUSCATION", "medium", "Obfuscation patterns (Chr() chains, StringReverse, long hex blobs)",
     r"(Chr\([^)]*\)\s*&\s*){6,}|StringReverse\s*\(|0x[0-9A-Fa-f]{200,}", ("LOADER",)),
]

_URL_RX = re.compile(r"https?://[^\s\"'<>)]+", re.I)
_IP_RX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_REG_RX = re.compile(r"\bHK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)\\[^\"'\r\n]+", re.I)
_PATH_RX = re.compile(r"\b[A-Za-z]:\\[^\"'<>|\r\n]{3,}")


def analyze_script(text: str, max_evidence: int = 5) -> Dict:
    """Rule-based behaviours + IOCs over recovered source. Heuristics, not verdicts."""
    lines = text.splitlines()
    behaviors = []
    compiled = [(r, re.compile(r[3], re.I)) for r in _RULES]
    for (bid, sev, title, _rx, fams), rx in compiled:
        ev = []
        total = 0
        for n, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith(";"):          # AutoIt comment
                continue
            if rx.search(line):
                total += 1
                if len(ev) < max_evidence:
                    ev.append(f"L{n}: {stripped[:140]}")
        if total:
            behaviors.append({"id": bid, "severity": sev, "title": title, "count": total,
                              "evidence": ev, "families": list(fams)})
    # combination escalation: download followed by execution
    ids = {b["id"] for b in behaviors}
    combos = []
    if "DOWNLOAD" in ids and ("PROC_EXEC" in ids or "FILE_DROP" in ids):
        combos.append("downloads content AND executes/drops files: dropper-like flow")
    if "PERSISTENCE" in ids and ("PROC_EXEC" in ids or "FILE_DROP" in ids):
        combos.append("persistence combined with process execution or file drops")
    if "INPUT_CAPTURE" in ids and ("DOWNLOAD" in ids or "SOCKETS" in ids):
        combos.append("input capture combined with network access: possible keylogger/exfiltration")
    order = {"high": 0, "medium": 1, "low": 2}
    behaviors.sort(key=lambda b: (order[b["severity"]], b["id"]))
    code = "\n".join(l for l in lines if not l.strip().startswith(";"))     # IOCs from live code only
    iocs = {
        "urls": sorted(set(_URL_RX.findall(code)))[:200],
        "ips": sorted({m for m in _IP_RX.findall(code) if not m.startswith(("0.", "127."))})[:200],
        "registry": sorted(set(_REG_RX.findall(code)))[:200],
        "paths": sorted(set(_PATH_RX.findall(code)))[:200],
    }
    return {"lines": len(lines), "chars": len(text), "behaviors": behaviors,
            "combinations": combos, "iocs": iocs}


# ------------------------------------------------------------------ driver
def analyze_embedded(path: str, save_dir: Optional[str] = None) -> Optional[Dict]:
    """Detect + extract + analyse. None when no embedded payload kind is recognised."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(64 << 20)
    except OSError:
        return None
    det = detect(data)
    if not det:
        marks = [b"AutoIt v3", b"AU3_", b"autoitscript.com"]
        marks += [m.decode().encode("utf-16le") for m in marks]        # Windows binaries keep these as UTF-16
        if any(m in data for m in marks):
            # runtime strings but no script marker: say so instead of staying silent
            return {"kind": "autoit", "version": "unknown", "offset": -1, "scripts": [], "saved": [],
                    "script": None, "interpreter_note": INTERPRETER_NOTE,
                    "extraction": "AutoIt runtime strings found but no compiled-script marker "
                                  "(script may be encrypted, stripped or stored in a form this scan misses)"}
        return None
    res: Dict = {"kind": det["kind"], "version": det["version"], "offset": det["offset"],
                 "interpreter_note": INTERPRETER_NOTE, "scripts": [], "saved": [],
                 "extraction": "", "script": None}
    scripts, note = extract_autoit(path, data)
    res["extraction"] = note
    if not scripts:
        return res
    sha = hashlib.sha256(data).hexdigest()[:16]
    base = save_dir or os.path.join(os.path.expanduser("~/.rpda"), "embedded", sha)
    try:
        os.makedirs(base, exist_ok=True)
    except OSError:
        base = ""
    merged = []
    for i, (name, text) in enumerate(scripts):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or f"script{i}.au3"
        res["scripts"].append({"name": name, "chars": len(text), "lines": len(text.splitlines())})
        if base:
            try:
                fp = os.path.join(base, f"{i}_{safe}")
                with open(fp, "w", encoding="utf-8", errors="replace") as fh:
                    fh.write(text)
                res["saved"].append(fp)
            except OSError:
                pass
        merged.append(text)
    res["script"] = analyze_script("\n".join(merged), max_evidence=5)
    res["script_full"] = analyze_script("\n".join(merged), max_evidence=200)
    return res


# --------------------------------------------------------------- rendering
def render_text(results: Dict) -> List[str]:
    emb = results.get("embedded")
    if not emb:
        return []
    full = bool(results.get("show_all_data"))
    r = ["", "EMBEDDED SCRIPT:", "-" * 60,
         f"  Kind        : {emb['kind']} " + (f"(marker {emb['version']} at file offset {emb['offset']:#x})"
                                         if emb["offset"] >= 0 else "(no script marker found)"),
         f"  Extraction  : {emb['extraction']}"]
    for s in emb.get("scripts", []):
        r.append(f"  Script      : {s['name']} ({s['lines']} lines, {s['chars']} chars)")
    for fp in emb.get("saved", []):
        r.append(f"  Saved to    : {fp}")
    an = (emb.get("script_full") if full else emb.get("script")) if emb.get("script") else None
    if an:
        if an["behaviors"]:
            r.append("  Script behaviours (heuristic, review manually):")
            for b in an["behaviors"]:
                r.append(f"    [{b['severity'].upper()}] {b['id']}: {b['title']} ({b['count']} site(s))")
                for ev in b["evidence"][: (len(b["evidence"]) if full else 3)]:
                    r.append(f"        {ev}")
        else:
            r.append("  Script behaviours: none matched the rules")
        for c in an["combinations"]:
            r.append(f"  !! {c}")
        for label, key in (("URLs", "urls"), ("IPs", "ips"), ("Registry", "registry"), ("Paths", "paths")):
            vals = an["iocs"].get(key) or []
            if vals:
                shown = vals if full else vals[:8]
                r.append(f"  {label:<10}: " + ("; ".join(shown)) + ("" if full or len(vals) <= 8
                                                                  else f"  (+{len(vals) - 8} more; use --show-all-data)"))
    r.append(f"  Note        : {emb['interpreter_note']}")
    r.append("")
    return r


def render_markdown(results: Dict) -> List[str]:
    emb = results.get("embedded")
    if not emb:
        return []
    full = bool(results.get("show_all_data"))
    md = ["", "## Embedded script", "",
          f"- **Kind**: {emb['kind']} " + (f"(marker `{emb['version']}` at offset `{emb['offset']:#x}`)"
                                      if emb["offset"] >= 0 else "(no script marker found)"),
          f"- **Extraction**: {emb['extraction']}"]
    for fp in emb.get("saved", []):
        md.append(f"- **Saved to**: `{fp}`")
    an = (emb.get("script_full") if full else emb.get("script")) if emb.get("script") else None
    if an:
        if an["behaviors"]:
            md += ["", "| Severity | Behaviour | Sites | Evidence |", "|---|---|---|---|"]
            for b in an["behaviors"]:
                ev = "<br>".join(f"`{e[:110]}`".replace("|", "/")
                                 for e in b["evidence"][: (len(b["evidence"]) if full else 2)])
                md.append(f"| {b['severity'].upper()} | **{b['id']}** {b['title']} | {b['count']} | {ev} |")
        else:
            md.append("- **Script behaviours**: none matched the rules")
        for c in an["combinations"]:
            md.append(f"> **Warning**: {c}")
        for label, key in (("URLs", "urls"), ("IPs", "ips"), ("Registry", "registry"), ("Paths", "paths")):
            vals = an["iocs"].get(key) or []
            if vals:
                shown = vals if full else vals[:8]
                md.append(f"- **{label}**: " + "; ".join(f"`{v}`" for v in shown)
                          + ("" if full or len(vals) <= 8 else f" *(+{len(vals) - 8} more; --show-all-data)*"))
    md += ["", f"> {emb['interpreter_note']}"]
    return md
