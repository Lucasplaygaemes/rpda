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
    info = {"valid": False, "image_base": None, "is_64": False, "is_dotnet": False}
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


def _int(x) -> Optional[int]:
    if isinstance(x, int):
        return x
    try:
        return int(str(x), 16) if str(x).lower().startswith("0x") else int(str(x))
    except (TypeError, ValueError):
        return None


def _s(x) -> str:
    return x if isinstance(x, str) else json.dumps(x, default=str)


def parse_speakeasy_report(report: Dict) -> EmuTrace:
    """Tolerant parser for the Speakeasy report (schema differs by version)."""
    t = EmuTrace()
    if not isinstance(report, dict):
        return t
    eps = report.get("entry_points") or []
    t.entry_points = len(eps)
    for ep in eps:
        if not isinstance(ep, dict):
            continue
        label = f"{ep.get('ep_type', '?')}@{ep.get('start_addr', '?')}"
        t.instr_count += _int(ep.get("instr_count")) or 0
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
    return t


def summarize_trace(t: EmuTrace) -> Dict:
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
            "top_apis": apis.most_common(12),
            "errors": t.errors[:10], "files": t.files[:20],
            "registry": t.registry[:20], "network": t.network[:20]}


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
def _worker(path: str, out: str, timeout: int) -> int:
    """Run inside a subprocess: emulate and dump the report as JSON."""
    import signal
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
        se = speakeasy.Speakeasy(logger=None)
        module = se.load_module(path)
        try:
            result["base"] = int(module.get_base())
        except Exception:
            pass
        se.run_module(module, all_entrypoints=True)
        result["ok"] = True
    except BaseException as e:  # keep partial report on any failure
        result["error"] = f"{type(e).__name__}: {e}"
    try:
        signal.alarm(0)
    except Exception:
        pass
    try:
        if se is not None:
            result["report"] = se.get_report()
    except BaseException as e:
        result["error"] = (result["error"] + f"; report: {type(e).__name__}: {e}").strip("; ")
    with open(out, "w") as fh:
        json.dump(result, fh, default=str)
    return 0 if result["report"] else 2


if __name__ == "__main__":
    sys.exit(_worker(sys.argv[1], sys.argv[2], int(sys.argv[3])))
