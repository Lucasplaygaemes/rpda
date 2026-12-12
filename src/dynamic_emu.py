"""Emulation backend for dynamic verification of Windows PE files.

The sample is EMULATED (Speakeasy/Unicorn), never executed natively, in a
separate worker process (rlimits + timeout; extra bwrap/firejail if present).
The worker writes the Speakeasy JSON report; everything else here is pure
parsing/correlation so it can be tested without the emulator.

Same status vocabulary as the Valgrind backend. Meaning differs slightly:
  CONFIRMED         behavioural finding (command/code exec, injection) whose
                    suspect API was actually called from the function
  REACHED_CLEAN     memory-bug finding whose suspect API ran (emulation does
                    not detect memory corruption: weak evidence)
  FUNCTION_REACHED  the function called some API, not the suspect one
  NOT_REACHED       no API activity from the function was observed. Only API
                    calls are recorded (no instruction coverage), so this is
                    weaker than the Valgrind NOT_REACHED
  ERROR_OTHER       emulator fault inside the function (can be emulator
                    limitation, not a real bug)
"""
import importlib.util
import json
import os
import re
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

BEHAVIORAL = {"COMMAND_INJECTION", "CODE_EXECUTION", "INJECTION", "SHELLCODE"}

CATEGORIES = [
    ("injection", r"writeprocessmemory|createremotethread|virtualallocex|setthreadcontext|"
                  r"queueuserapc|ntmapviewofsection|ntwritevirtualmemory|rtlcreateuserthread"),
    ("process", r"createprocess|winexec|shellexecute|ntcreateuserprocess|system$|_wsystem|"
                r"createthread|loadlibrary|getprocaddress"),
    ("network", r"internet|wsa|socket|connect|send|recv|urldownload|http|dns|gethostby|"
                r"getaddrinfo|winhttp"),
    ("registry", r"^reg|ntsetvaluekey|ntcreatekey"),
    ("file", r"createfile|writefile|readfile|deletefile|copyfile|movefile|findfirstfile|"
             r"ntcreatefile"),
    ("persistence", r"createservice|startservice|regsetvalue|schtasks"),
    ("anti_debug", r"isdebuggerpresent|checkremotedebugger|ntqueryinformationprocess|"
                   r"outputdebugstring|ntsetinformationthread"),
    ("crypto", r"crypt|bcrypt"),
    ("memory", r"virtualalloc|virtualprotect|heapalloc|heapcreate"),
]


# --------------------------------------------------------------- PE helpers
def pe_info(path: str) -> Dict:
    """Minimal header parse: image_base, is_64, is_dotnet. Never raises."""
    info = {"valid": False, "image_base": None, "image_size": None, "is_64": False, "is_dotnet": False}
    try:
        with open(path, "rb") as fh:
            d = fh.read(4096)
        if d[:2] != b"MZ":
            return info
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if pe + 24 > len(d) or d[pe:pe + 4] != b"PE\0\0":
            return info
        opt = pe + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        if opt + 60 <= len(d):
            info["image_size"] = struct.unpack_from("<I", d, opt + 56)[0] or None
        if magic == 0x20B:
            info["is_64"] = True
            info["image_base"] = struct.unpack_from("<Q", d, opt + 24)[0]
            dd = opt + 112
        elif magic == 0x10B:
            info["image_base"] = struct.unpack_from("<I", d, opt + 28)[0]
            dd = opt + 96
        else:
            return info
        clr_rva, clr_size = struct.unpack_from("<II", d, dd + 14 * 8)
        info["is_dotnet"] = bool(clr_rva and clr_size)
        info["valid"] = True
    except (OSError, struct.error):
        pass
    return info


def emulator_available() -> bool:
    try:
        return importlib.util.find_spec("speakeasy") is not None
    except (ImportError, ValueError):
        return False


# --------------------------------------------------------------- API names
def norm_api(name: str) -> str:
    """kernel32.dll_CreateFileW / sym.imp.KERNEL32.dll_CreateFileW / CreateFileA
    -> 'createfile'."""
    n = name or ""
    n = re.sub(r"^(sym\.imp\.|imp\.)", "", n)
    n = n.split("!")[-1]
    n = re.sub(r"^[A-Za-z0-9_]+\.dll_", "", n, flags=re.I)
    if "." in n:                       # kernel32.CreateFileA / KERNEL32.dll.CreateFileA
        n = n.rsplit(".", 1)[-1]
    n = re.sub(r"^(dll|exe|sys)_", "", n, flags=re.I)
    if len(n) > 4 and n[-1] in "AW" and n[-2].islower():
        n = n[:-1]
    return n.lower()


def categorize(api: str) -> Optional[str]:
    a = norm_api(api)
    for cat, rx in CATEGORIES:
        if re.search(rx, a):
            return cat
    return None


# --------------------------------------------------------------- trace
@dataclass
class ApiCall:
    pc: int
    api: str
    args: List[str] = field(default_factory=list)
    ret: Optional[str] = None
    ep: str = ""


@dataclass
class EmuTrace:
    calls: List[ApiCall] = field(default_factory=list)
    errors: List[Dict] = field(default_factory=list)
    entry_points: int = 0
    instr_count: int = 0
    files: List[str] = field(default_factory=list)
    registry: List[str] = field(default_factory=list)
    network: List[str] = field(default_factory=list)
    base: Optional[int] = None
    events: List[Dict] = field(default_factory=list)     # non-API events (process_create, mem_alloc...)
    extras: Dict[str, List[str]] = field(default_factory=dict)  # dynamic_code, dropped_files, accesses...


def _compact(d, limit: int = 160) -> str:
    """Short, schema-agnostic one-line view of an event/record."""
    if isinstance(d, dict):
        parts = []
        for k, v in d.items():
            if k in ("pos", "tick", "tid", "pid") and not isinstance(v, (str, int)):
                continue
            if isinstance(v, (dict, list)):
                v = _compact(v, 60)
            parts.append(f"{k}={v}")
        out = ", ".join(parts)
    elif isinstance(d, list):
        out = "[" + ", ".join(_compact(x, 40) for x in d[:4]) + ("…" if len(d) > 4 else "") + "]"
    else:
        out = str(d)
    return out if len(out) <= limit else out[:limit - 1] + "…"


_EXTRA_KEYS = ("dynamic_code", "dropped_files", "accesses", "memory", "coverage")


def _collect_run_extras(ep: Dict, t: "EmuTrace", label: str) -> None:
    for e in ep.get("events") or []:
        if isinstance(e, dict) and e.get("event") not in (None, "api"):
            d = {k: v for k, v in e.items() if k not in ("event", "pos")}
            pc = _event_pc(e)
            t.events.append({"kind": str(e["event"]), "pc": pc, "detail": _compact(d), "ep": label,
                             "fields": {k: str(v)[:120] for k, v in d.items()
                                        if not isinstance(v, (dict, list))}})
    for key in _EXTRA_KEYS:
        v = ep.get(key)
        if not v:
            continue
        items = []
        if isinstance(v, list):
            items = [_compact(x) for x in v]
        elif isinstance(v, dict):
            for k2, v2 in v.items():
                if v2:
                    items.append(f"{k2}: " + (f"{len(v2)} item(s) " + _compact(v2[:3], 120)
                                              if isinstance(v2, list) else _compact(v2, 120)))
        if items:
            t.extras.setdefault(key, []).extend(f"[{label}] {x}" for x in items)


def _int(x) -> Optional[int]:
    if isinstance(x, int):
        return x
    try:
        return int(str(x), 16) if str(x).lower().startswith("0x") else int(str(x))
    except (TypeError, ValueError):
        return None


def _s(x) -> str:
    return x if isinstance(x, str) else json.dumps(x, default=str)


_PC_KEYS = ("pc", "address", "addr", "caller", "ip")
_NAME_KEYS = ("api_name", "api", "name_of_api")
_ARG_KEYS = ("args", "arguments", "params")
_RET_KEYS = ("ret_val", "ret", "return_value", "retval")


def _first(d: Dict, keys):
    for k in keys:
        if k in d:
            return d[k]
    return None


def _fmt_arg(x) -> str:
    if isinstance(x, dict) and ("display" in x or "value" in x):
        v = x.get("display", x.get("value"))
        if isinstance(v, (dict, list)):
            v = _compact(v, 200)
        return (f"{x['name']}={v}" if x.get("name") else str(v))[:200]
    return _s(x)[:200]


def _event_pc(d: Dict):
    pc = _int(_first(d, _PC_KEYS))
    if pc is None and isinstance(d.get("pos"), dict):
        pc = _int(d["pos"].get("pc"))
    return pc


def _walk_api_records(obj, t: "EmuTrace", ep: str, depth: int = 0) -> None:
    """Schema-independent: any dict with an API-name key and a pc-like key."""
    if depth > 8:
        return
    if isinstance(obj, dict):
        name = _first(obj, _NAME_KEYS)
        pc = _event_pc(obj)
        if isinstance(name, str) and name and pc is not None:
            args = _first(obj, _ARG_KEYS) or []
            if not isinstance(args, list):
                args = [args]
            ret = _first(obj, _RET_KEYS)
            t.calls.append(ApiCall(pc, name, [_fmt_arg(x) for x in args][:8],
                                   None if ret is None else _s(ret), ep))
            return
        label = ep
        if "ep_type" in obj or "start_addr" in obj or "start_address" in obj:
            label = (f"{obj.get('ep_type') or obj.get('type', '?')}@"
                     f"{obj.get('start_addr') or obj.get('start_address', '?')}")
        for v in obj.values():
            _walk_api_records(v, t, label, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _walk_api_records(v, t, ep, depth + 1)


def parse_speakeasy_report(report: Dict) -> EmuTrace:
    """Tolerant parser for the Speakeasy report (schema differs by version)."""
    t = EmuTrace()
    if not isinstance(report, dict):
        return t
    eps = report.get("entry_points") or report.get("runs") or []
    t.entry_points = len(eps)
    for ep in eps:
        if not isinstance(ep, dict):
            continue
        label = (f"{ep.get('ep_type') or ep.get('type', '?')}@"
                 f"{ep.get('start_addr') or ep.get('start_address', '?')}")
        t.instr_count += _int(ep.get("instr_count") or ep.get("instruction_count")) or 0
        if not ep.get("apis") and isinstance(ep.get("events"), list):
            _walk_api_records(ep["events"], t, label)
        _collect_run_extras(ep, t, label)
        for a in ep.get("apis") or []:
            pc = _int(a.get("pc"))
            if pc is None:
                continue
            t.calls.append(ApiCall(pc, str(a.get("api_name") or ""),
                                   [_s(x)[:80] for x in (a.get("args") or [])][:6],
                                   None if a.get("ret_val") is None else _s(a.get("ret_val")),
                                   label))
        err = ep.get("error")
        if isinstance(err, dict) and err:
            t.errors.append({"pc": _int(err.get("pc")), "type": str(err.get("type", "error")),
                             "instr": str(err.get("instr", "")), "ep": label})
        for fa in ep.get("file_access") or []:
            if isinstance(fa, dict):
                t.files.append(f"{fa.get('event', '?')} {fa.get('path', '?')}")
        for ra in ep.get("registry_access") or []:
            if isinstance(ra, dict):
                t.registry.append(f"{ra.get('event', '?')} {ra.get('path', '?')}")
        net = ep.get("network_events") or {}
        if isinstance(net, dict):
            for tr in net.get("traffic") or []:
                if isinstance(tr, dict):
                    t.network.append(f"{tr.get('type', '?')} {tr.get('server', '')}:{tr.get('port', '')}")
            for dn in net.get("dns") or []:
                if isinstance(dn, dict):
                    t.network.append(f"dns {dn.get('query', '?')}")
    if not t.calls:
        # Unknown schema: harvest any record that looks like an API call.
        _walk_api_records(report, t, "?")
        if not t.entry_points:
            t.entry_points = 1 if t.calls else 0
    return t


# Behaviour rules: (id, severity, title, api regex, optional arg regex)
_BEHAVIOR_RULES = [
    ("PROC_ELEVATED", "high", "Launches a process requesting elevation (runas)",
     r"shellexecute|createprocess|winexec", r"\brunas\b"),
    ("INJECTION", "high", "Process/thread injection primitives",
     r"writeprocessmemory|createremotethread|queueuserapc|setthreadcontext|ntmapviewofsection|"
     r"ntunmapviewofsection|rtlcreateuserthread", None),
    ("EXEC_MEMORY", "high", "Allocates/changes memory as executable",
     r"virtualalloc|virtualprotect|ntallocatevirtualmemory|ntprotectvirtualmemory", r"execute"),
    ("DOWNLOAD", "high", "Downloads content from the network",
     r"urldownloadtofile|internetopenurl|internetreadfile|httpsendrequest|winhttpsendrequest", None),
    ("PERSISTENCE", "high", "Creates services/scheduled persistence or Run keys",
     r"createservice|regsetvalue|regcreatekey", r"run|service|schedule|\.exe"),
    ("PROC_CREATE", "medium", "Starts another process",
     r"shellexecute|createprocess|winexec|ntcreateuserprocess", None),
    ("NETWORK", "medium", "Network activity",
     r"wsastartup|^connect$|^send$|^recv$|internetopen|internetconnect|gethostbyname|getaddrinfo|"
     r"winhttpopen|winhttpconnect|socket$", None),
    ("ANTI_DEBUG", "medium", "Anti-debugging / analysis checks",
     r"isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|outputdebugstring|"
     r"ntsetinformationthread", None),
    ("FILE_DROP", "medium", "Creates/overwrites files for writing",
     r"^createfile[aw]?$", r"generic_write|file_append_data|create_always|create_new|truncate_existing"),
    ("FILE_DROP", "medium", "Copies/moves files to an executable name",
     r"movefile|copyfile", r"\.(exe|dll|bat|ps1|vbs|sys)\b"),
    ("ANTI_VM", "medium", "Probes for Wine / virtualization artefacts",
     r"^getprocaddress$", r"wine_get|vboxservice|vmtoolsd|vmware"),
    ("DYN_RESOLVE", "low", "Resolves APIs dynamically at runtime",
     r"^getprocaddress$|^ldrgetprocedureaddress$", None),
]


def detect_behaviors(t: "EmuTrace", max_evidence: int = 6) -> List[Dict]:
    """Rule-based behaviour flags over the emulated trace. Heuristics, not verdicts."""
    out: Dict[str, Dict] = {}

    def add(bid, sev, title, ev):
        e = out.setdefault(bid, {"id": bid, "severity": sev, "title": title, "evidence": []})
        if ev not in e["evidence"] and len(e["evidence"]) < max_evidence:
            e["evidence"].append(ev)

    for c in t.calls:
        name = norm_api(c.api)
        blob = " ".join(c.args).lower()
        for bid, sev, title, rx_api, rx_arg in _BEHAVIOR_RULES:
            if re.search(rx_api, name) and (rx_arg is None or re.search(rx_arg, blob)):
                add(bid, sev, title, f"{c.pc:#x} {c.api}({'; '.join(c.args)[:140]})")
    for e in t.events:
        if e["kind"] == "process_create":
            add("PROC_CREATE", "medium", "Starts another process", f"process_create: {e['detail'][:160]}")
    if t.extras.get("dynamic_code"):
        add("DYNAMIC_CODE", "high", "Executes code generated at runtime", t.extras["dynamic_code"][0][:160])
    if t.extras.get("dropped_files"):
        add("FILE_DROP", "high", "Drops files to disk", t.extras["dropped_files"][0][:160])
    for r in t.registry[:3]:
        if re.search(r"\\run|services|winlogon", r, re.I):
            add("PERSISTENCE", "high", "Creates services/scheduled persistence or Run keys", f"registry: {r[:140]}")
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out.values(), key=lambda b: (order[b["severity"]], b["id"]))


def _faults(t: "EmuTrace") -> List[Dict]:
    """Emulator faults. Each error is enriched only with the 'exception' event of the SAME run
    (matched by run label); exception events with no matching error become faults of their own."""
    exc_by_ep: Dict[str, Dict] = {}
    for e in t.events:
        if e["kind"] == "exception":
            exc_by_ep.setdefault(e.get("ep", ""), e)
    out, used = [], set()
    for err in t.errors:
        err = dict(err)
        e = exc_by_ep.get(err.get("ep", ""))
        if e is not None and not err.get("instr"):
            f = e["fields"]
            err["instr"] = f.get("instruction", "")
            err["code"] = f.get("exception_code", "")
            err["handler"] = f.get("handler_address", "")
            used.add(err.get("ep", ""))
        out.append(err)
    for ep, e in exc_by_ep.items():
        if ep not in used and not any(x.get("ep", "") == ep for x in t.errors):
            f = e["fields"]
            out.append({"type": "exception", "instr": f.get("instruction", ""),
                        "code": f.get("exception_code", ""), "handler": f.get("handler_address", ""),
                        "pc": e.get("pc"), "ep": ep})
    return out


def coverage_warning(t: "EmuTrace") -> str:
    """One-line warning when emulation stopped on a fault (empty string if it ended normally)."""
    faults = _faults(t)
    if not faults:
        return ""
    f = faults[0]
    where = ""
    for e in t.events:
        if e["kind"] == "exception":
            m = re.search(r"eip=(0x[0-9a-fA-F]+)", e["detail"])
            if m:
                where = m.group(1)
            break
    where = where or (f"{f['pc']:#x}" if isinstance(f.get("pc"), int) else "?")
    return (f"INCOMPLETE COVERAGE: emulation stopped at {where} ({f.get('type')}) after "
            f"{len(t.calls)} API call(s); later behaviour was NOT observed")


def summarize_trace(t: EmuTrace, full: bool = False) -> Dict:
    big = 10 ** 9
    cats: Counter = Counter()
    apis: Counter = Counter()
    for c in t.calls:
        apis[c.api] += 1
        cat = categorize(c.api)
        if cat:
            cats[cat] += 1
    return {"api_calls": len(t.calls), "entry_points": t.entry_points,
            "instructions": t.instr_count,
            "categories": dict(cats),
            "top_apis": apis.most_common(big if full else 60),
            "timeline": [{"pc": c.pc, "api": c.api, "args": c.args if full else c.args[:6], "ret": c.ret}
                         for c in (t.calls if full else t.calls[:80])],
            "behaviors": detect_behaviors(t, big if full else 6),
            "coverage_warning": coverage_warning(t),
            "events": t.events if full else t.events[:30],
            "event_counts": dict(Counter(e["kind"] for e in t.events)),
            "extras": {k: (v if full else v[:10]) for k, v in t.extras.items()},
            "errors": _faults(t)[:10], "files": t.files[:20],
            "registry": t.registry[:20], "network": t.network[:20]}


_LOG_API = re.compile(r"(0x[0-9a-fA-F]+): '([A-Za-z0-9_.@$?]+)\((.*)\)' -> (\S+)")
_LOG_EXEC = re.compile(r"\* exec: (\S+)")


def parse_speakeasy_log(text: str) -> EmuTrace:
    """Fallback: rebuild the API trace from Speakeasy's own log lines, e.g.
    0x4039b8: 'shell32.ShellExecuteA(hwnd: 0x0, lpFile: "x")' -> 0x21
    Independent of the JSON report schema."""
    t = EmuTrace()
    ep = "?"
    for line in (text or "").splitlines():
        m = _LOG_EXEC.search(line)
        if m:
            ep = m.group(1)
            t.entry_points += 1
            continue
        m = _LOG_API.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        t.calls.append(ApiCall(pc, m.group(2), [m.group(3)[:200]] if m.group(3) else [],
                               m.group(4), ep))
    return t


# --------------------------------------------------------------- correlation
def determine_status_emu(vuln, func_lo: int, func_hi: int, trace: Optional[EmuTrace],
                         delta: int, suspect_apis: Set[str], vuln_key: str,
                         ) -> Tuple[str, List[str]]:
    """Pure decision in STATIC address space (runtime pc - delta)."""
    if trace is None:
        return "NOT_RUN", ["no emulation trace"]
    hits = [c for c in trace.calls if func_lo <= c.pc - delta < func_hi]
    matched = [c for c in hits if norm_api(c.api) in suspect_apis]
    errs = [e for e in trace.errors
            if e.get("pc") is not None and func_lo <= e["pc"] - delta < func_hi]
    if matched:
        c = matched[0]
        arg = f"({', '.join(c.args[:3])})" if c.args else ""
        if vuln_key in BEHAVIORAL:
            return "CONFIRMED", [f"emulation: {c.api}{arg} called from this function "
                                 f"[{c.ep}]; {len(matched)} call(s)"]
        return "REACHED_CLEAN", [f"emulation: suspect API {c.api} executed; emulation does "
                                 "not detect memory corruption (weak evidence)"]
    if errs:
        e = errs[0]
        return "ERROR_OTHER", [f"emulator fault in function: {e['type']} {e['instr']} "
                               "(may be an emulator limitation)"]
    if hits:
        names = sorted({c.api for c in hits})[:4]
        return "FUNCTION_REACHED", [f"function called APIs ({', '.join(names)}) but not the "
                                    "suspect one"]
    return "NOT_REACHED", ["no API activity from this function observed "
                           "(emulation records API calls only, not instruction coverage)"]


# --------------------------------------------------------------- worker
def _to_plain(r):
    """Normalise whatever a Speakeasy version returns into plain dict/list."""
    if isinstance(r, (bytes, bytearray)):
        r = r.decode("utf-8", "replace")
    if isinstance(r, str):
        try:
            return json.loads(r)
        except ValueError:
            return None
    if isinstance(r, (dict, list)):
        return r
    for name in ("model_dump", "to_dict", "dict", "as_dict"):
        fn = getattr(r, name, None)
        if callable(fn):
            try:
                return _to_plain(fn())
            except Exception:
                continue
    try:
        return json.loads(json.dumps(vars(r), default=str))
    except Exception:
        return None


def _extract_report(se):
    for name in ("get_json_report", "get_report"):
        fn = getattr(se, name, None)
        if not callable(fn):
            continue
        try:
            d = _to_plain(fn())
        except Exception:
            continue
        if d:
            return d
    return None


def _call_supported(fn, *args, **kwargs):
    """Call fn with only the keyword arguments its signature accepts, so the
    worker survives Speakeasy API differences between versions."""
    import inspect
    try:
        params = inspect.signature(fn).parameters
        if not any(p.kind == p.VAR_KEYWORD for p in params.values()):
            kwargs = {k: v for k, v in kwargs.items() if k in params}
    except (TypeError, ValueError):
        pass
    return fn(*args, **kwargs)


# ------------------------------------------------ deep pass + static/dynamic cross-check
_MAIN_RX = re.compile(r"(^|[._])(w?main|w?winmain|dllmain|_?start)$", re.I)


def _addr_of(x) -> Optional[int]:
    if isinstance(x, dict):
        x = x.get("address", x.get("addr"))
    else:
        x = getattr(x, "address", None)
    return _int(x)


def _field(f, name, default=None):
    return f.get(name, default) if isinstance(f, dict) else getattr(f, name, default)


def select_call_targets(functions, limit: int = 6) -> List[int]:
    """Functions worth calling directly when the normal run stopped early: main-like
    entries first, then the functions that call the most distinct suspicious imports."""
    sus = [r[3] for r in _BEHAVIOR_RULES if r[0] in
           ("INJECTION", "DOWNLOAD", "PERSISTENCE", "PROC_CREATE", "PROC_ELEVATED", "NETWORK")]
    rx = re.compile("|".join(f"(?:{x})" for x in sus))
    scored = []
    for f in functions or []:
        addr = _addr_of(f)
        if not addr:
            continue
        name = str(_field(f, "name", "") or "")
        callees = {norm_api(str(c)) for c in ((_field(f, "calls", []) or [])
                                              + (_field(f, "imports", []) or []))}
        hits = sum(1 for c in callees if c and rx.search(c))
        is_main = bool(_MAIN_RX.search(name))
        if hits or is_main:
            scored.append((0 if is_main else 1, -hits, addr))
    scored.sort()
    out: List[int] = []
    for _m, _h, a in scored:
        if a not in out:
            out.append(a)
        if len(out) >= max(1, limit):
            break
    if len(out) < limit:       # fill up with the busiest application functions (not CRT/library)
        rest = []
        for f in functions or []:
            a = _addr_of(f)
            if not a or a in out or _field(f, "origin", "unknown") in ("crt", "framework", "library"):
                continue
            if not _field(f, "reachable", True):
                continue
            n = len(_field(f, "calls", []) or []) + len(_field(f, "imports", []) or [])
            if n:
                rest.append((-n, a))
        rest.sort()
        out += [a for _n, a in rest[:limit - len(out)]]
    return out


def merge_trace(main: "EmuTrace", sub: "EmuTrace", label: str) -> Dict:
    """Fold a deep-pass trace into the main trace; returns a small per-pass summary."""
    for c in sub.calls:
        c.ep = label
    main.calls.extend(sub.calls)
    for e in sub.events:
        e["ep"] = label
    main.events.extend(sub.events)
    for k, v in sub.extras.items():
        main.extras.setdefault(k, []).extend(v)
    for er in sub.errors:
        er["ep"] = label
    main.errors.extend(sub.errors)
    main.entry_points += max(1, sub.entry_points)
    main.instr_count += sub.instr_count
    main.files += sub.files; main.registry += sub.registry; main.network += sub.network
    return {"label": label, "api_calls": len(sub.calls),
            "fault": bool(_faults(sub)), "ok": True, "error": ""}


def cross_check(capabilities: Dict[str, List[str]], t: "EmuTrace") -> Dict:
    """Imported capability families (static) vs APIs actually observed in emulation."""
    seen = {norm_api(c.api) for c in t.calls}
    rows = []
    for fam, apis in sorted((capabilities or {}).items()):
        imported = sorted({str(a) for a in apis})
        obs = [a for a in imported if norm_api(a) in seen]
        rows.append({"family": fam, "imported": len(imported), "observed": obs,
                     "missing": [a for a in imported if a not in obs]})
    resolved = []
    for c in t.calls:
        if norm_api(c.api) in ("getprocaddress", "ldrgetprocedureaddress"):
            for a in c.args:
                m = re.match(r"lpProcName=(.+)$", a)
                if m and not m.group(1).startswith("0x") and m.group(1) not in resolved:
                    resolved.append(m.group(1))
    total_i = sum(r["imported"] for r in rows)
    total_o = sum(len(r["observed"]) for r in rows)
    return {"families": rows, "imported_total": total_i, "observed_total": total_o,
            "resolved_at_runtime": resolved[:40]}


def module_base(module, se=None, image_base: Optional[int] = None) -> Optional[int]:
    """Loaded base of a Speakeasy module across versions (get_base(), .base, .image_base...),
    falling back to the report's image_base and finally the PE's preferred ImageBase."""
    for name in ("get_base", "get_image_base"):
        fn = getattr(module, name, None)
        if callable(fn):
            try:
                v = _int(fn())
                if v:
                    return v
            except Exception:
                pass
    for name in ("base", "image_base", "ImageBase", "load_address"):
        v = _int(getattr(module, name, None)) if not callable(getattr(module, name, None)) else None
        if v:
            return v
    if se is not None:
        try:
            v = _int((_extract_report(se) or {}).get("image_base"))
            if v:
                return v
        except Exception:
            pass
    return image_base


def split_deep_log(text: str) -> Dict[str, str]:
    """stderr of the deep worker -> {label: log segment} using the RPDA-TARGET markers."""
    out: Dict[str, List[str]] = {}
    cur = None
    for line in (text or "").splitlines():
        m = re.match(r"RPDA-TARGET (\S+)", line)
        if m:
            cur = m.group(1); out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def deep_diag(report) -> str:
    """Why did a deep pass see nothing? Short, schema-agnostic summary of its report."""
    if not isinstance(report, dict):
        return "no report"
    runs = report.get("runs") or report.get("entry_points") or []
    kinds = Counter()
    for r in runs if isinstance(runs, list) else []:
        for e in (r.get("events") or []) if isinstance(r, dict) else []:
            if isinstance(e, dict):
                kinds[str(e.get("event", "?"))] += 1
    first = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], dict) else {}
    return (f"report has {len(runs) if isinstance(runs, list) else '?'} run(s), events={dict(kinds) or '{}'}, "
            f"api_call_count={first.get('api_call_count', '?')}, ret={first.get('return_value', '?')}, "
            f"errors={report.get('errors') or []}")[:300]


def _worker_deep(path: str, out: str, timeout: int, targets_path: str) -> int:
    """Fresh emulator per target: load the image and call the function directly."""
    import signal
    import logging
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s - %(levelname)s - %(message)s")
    result = {"ok": False, "error": "", "passes": []}
    try:
        with open(targets_path) as fh:
            targets = [int(x) for x in json.load(fh)][:12]
    except Exception as e:
        result["error"] = f"bad targets: {e}"
        targets = []
    per = max(3, int(timeout) // max(1, len(targets)))
    image_base = pe_info(path).get("image_base")

    def _alarm(*_a):
        raise TimeoutError("emulation timeout")
    try:
        signal.signal(signal.SIGALRM, _alarm)
    except (ValueError, AttributeError):
        pass
    try:
        import speakeasy  # type: ignore
    except BaseException as e:
        result["error"] = f"{type(e).__name__}: {e}"
        targets = []
    for addr in targets:
        ps = {"label": f"call@{addr:#x}", "ok": False, "error": "", "report": None, "base": None}
        se = None
        try:
            sys.stderr.write(f"RPDA-TARGET {ps['label']}\n"); sys.stderr.flush()
            signal.alarm(per)
            se = _call_supported(speakeasy.Speakeasy, logger=None)
            module = se.load_module(path)
            base = module_base(module, se, image_base)
            ps["base"] = base
            target = addr + ((base - image_base) if image_base is not None else 0)
            _call_supported(se.call, target, [])
            ps["ok"] = True
        except BaseException as e:
            ps["error"] = f"{type(e).__name__}: {e}"
        try:
            signal.alarm(0)
        except Exception:
            pass
        try:
            if se is not None:
                ps["report"] = _extract_report(se)
        except BaseException as e:
            ps["error"] = (ps["error"] + f"; report: {type(e).__name__}: {e}").strip("; ")
        result["passes"].append(ps)
    result["ok"] = any(p["report"] for p in result["passes"])
    with open(out, "w") as fh:
        json.dump(result, fh, default=str)
    return 0 if result["ok"] else 2


def _worker(path: str, out: str, timeout: int) -> int:
    """Run inside a subprocess: emulate and dump the report as JSON."""
    import signal
    import logging
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s - %(levelname)s - %(message)s")
    result = {"ok": False, "error": "", "report": None, "base": None}
    se = None
    module = None

    def _alarm(*_a):
        raise TimeoutError("emulation timeout")
    try:
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(max(1, int(timeout)))
    except (ValueError, AttributeError):
        pass
    try:
        import speakeasy  # type: ignore
        se = _call_supported(speakeasy.Speakeasy, logger=None)
        module = se.load_module(path)
        result["base"] = module_base(module, None, pe_info(path).get("image_base"))
        _call_supported(se.run_module, module, all_entrypoints=True)
        result["ok"] = True
    except BaseException as e:  # keep partial report on any failure
        result["error"] = f"{type(e).__name__}: {e}"
    try:
        signal.alarm(0)
    except Exception:
        pass
    try:
        if se is not None:
            result["report"] = _extract_report(se)
    except BaseException as e:
        result["error"] = (result["error"] + f"; report: {type(e).__name__}: {e}").strip("; ")
    with open(out, "w") as fh:
        json.dump(result, fh, default=str)
    return 0 if result["report"] else 2


if __name__ == "__main__":
    if len(sys.argv) == 5:
        sys.exit(_worker_deep(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]))
    if len(sys.argv) != 4:
        sys.stderr.write("internal worker: dynamic_emu.py <pe-file> <out.json> <timeout> [targets.json]\n")
        sys.exit(64)
    sys.exit(_worker(sys.argv[1], sys.argv[2], int(sys.argv[3])))
