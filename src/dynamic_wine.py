"""Sandboxed Wine execution backend: helpers (pure, unit-testable).

The sample is really executed by Wine inside bubblewrap/firejail (no network, read-only root,
writable work dir only) on a throw-away WINEPREFIX under a headless X server. Wine's `+relay`
debug channel logs every API call with real arguments and return values; we keep only the calls
issued FROM the sample's own image (return address inside [ImageBase, ImageBase+SizeOfImage)),
which removes Wine's internal chatter and gives a trace comparable to the emulation one.

Wine is NOT a security boundary. Suspicious samples run only with --dynamic-allow-malware, and a
disposable VM is the recommended environment for real malware.
"""
from __future__ import annotations

import re
import shlex
import shutil
from collections import Counter
from typing import Dict, List, Optional, Tuple

from .dynamic_emu import ApiCall, EmuTrace, _faults, norm_api

# +relay is verbose; the log size is capped by the RLIMIT_FSIZE that run_command applies
# (DynamicConfig.file_limit_mb, raised for Wine by the caller), not from inside the sandbox.
DEFAULT_CHANNELS = "-all,+relay"

_TID = r"[0-9a-fA-F]{4,8}"
_CALL = re.compile(rf"^{_TID}:(?:trace:relay:\w+\s+)?Call\s+([\w.@$?-]+?)\.([\w@$?]+)\((.*)\)\s+ret=([0-9a-fA-F]+)\s*$")
_RET = re.compile(rf"^({_TID}):(?:trace:relay:\w+\s+)?Ret\s+([\w.@$?-]+?)\.([\w@$?]+)\(.*\)\s+retval=([0-9a-fA-F]+)\s+ret=([0-9a-fA-F]+)")
_CALL_TID = re.compile(rf"^({_TID}):")
_MSG = re.compile(r"^(?:%s:)?(err|fixme):(\w+):(.*)$" % _TID)


def wine_binary() -> Optional[str]:
    """RPDA_WINE=/path/to/wine overrides the PATH lookup (useful when several Wine builds exist)."""
    import os
    forced = os.environ.get("RPDA_WINE")
    if forced and os.path.isfile(forced) and os.access(forced, os.X_OK):
        return forced
    return shutil.which("wine") or shutil.which("wine64")


def wine_identity() -> str:
    """'path (version)' of the Wine that will be used, for the report."""
    import subprocess
    b = wine_binary()
    if not b:
        return ""
    try:
        v = subprocess.run([b, "--version"], capture_output=True, text=True, timeout=15).stdout.strip()
    except Exception:
        v = "version unknown"
    return f"{b} ({v})"


def wine_available() -> Tuple[bool, str]:
    if not wine_binary():
        return False, "wine not installed (apt install wine / ./install.sh --full)"
    if not shutil.which("xvfb-run"):
        return False, "xvfb-run not installed (apt install xvfb / ./install.sh --full)"
    if not shutil.which("xauth"):
        return False, "xauth not installed (needed by xvfb-run; apt install xauth / ./install.sh --full)"
    return True, ""


def sandbox_extra_args(uid: Optional[int] = None, isdir=None) -> List[str]:
    """bubblewrap options for Wine. The root is read-only but wineserver insists on creating
    /run/user/<uid>/wine, so give it a private writable tmpfs there (only if the dir exists)."""
    import os
    uid = os.getuid() if uid is None else uid
    isdir = isdir or os.path.isdir
    p = f"/run/user/{uid}"
    return ["--tmpfs", p] if isdir(p) else []


def split_args(s: str) -> List[str]:
    """Top-level comma split that respects "..." / L"..." strings."""
    out, cur, q, esc = [], [], False, False
    for ch in s:
        if q:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                q = False
            continue
        if ch == '"':
            q = True
            cur.append(ch)
        elif ch == ",":
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or out:
        out.append(tail)
    return [a for a in out if a != ""]


def _clean_arg(a: str) -> str:
    a = a.strip()
    m = re.match(r'^[LlUu]?"(.*)"$', a)
    if m:
        return m.group(1)[:200]
    # "0000000a" -> 0xa; keep non-hex tokens (flags, struct dumps) as they are
    if re.fullmatch(r"[0-9a-fA-F]{8}|[0-9a-fA-F]{16}", a):
        return hex(int(a, 16))
    return a[:200]


def parse_relay(text: str, image_base: Optional[int], image_size: Optional[int],
                keep_all: bool = False, max_calls: int = 200_000) -> Tuple[EmuTrace, Dict]:
    """Parse Wine +relay output into an EmuTrace of calls issued from the sample image.

    Returns (trace, stats). stats: total_calls, sample_calls, messages (wine err/fixme lines),
    threads. With keep_all, calls from outside the image are kept too (can be huge)."""
    t = EmuTrace()
    stats = {"total_calls": 0, "sample_calls": 0, "messages": [], "threads": 0,
             "message_counts": {}}
    lo = image_base
    hi = (image_base + image_size) if (image_base is not None and image_size) else None
    stacks: Dict[str, List[Optional[ApiCall]]] = {}
    msg_counts: Counter = Counter()
    tids = set()
    for line in (text.splitlines() if isinstance(text, str) else text):
        line = line.rstrip("\n")
        m = _CALL.match(line)
        if m:
            stats["total_calls"] += 1
            tid = _CALL_TID.match(line).group(1)
            tids.add(tid)
            mod, fn, args, ret = m.group(1), m.group(2), m.group(3), int(m.group(4), 16)
            inside = lo is None or (lo <= ret < (hi if hi else lo + 0x10000000))
            call = None
            if (inside or keep_all) and len(t.calls) < max_calls:
                call = ApiCall(ret, f"{mod.lower()}.{fn}", [_clean_arg(a) for a in split_args(args)][:8],
                               None, f"tid{tid}")
                t.calls.append(call)
                if inside:
                    stats["sample_calls"] += 1
            stacks.setdefault(tid, []).append(call)
            continue
        m = _RET.match(line)
        if m:
            st = stacks.get(m.group(1)) or []
            if st:
                call = st.pop()
                if call is not None:
                    call.ret = hex(int(m.group(4), 16))
            continue
        m = _MSG.match(line)
        if m:
            key = f"{m.group(1)}:{m.group(2)}"
            msg_counts[key] += 1
            if len(stats["messages"]) < 40:
                stats["messages"].append(line.strip()[:200])
    stats["threads"] = len(tids)
    stats["message_counts"] = dict(msg_counts)
    t.entry_points = 1 if t.calls else 0
    return t, stats


def parse_relay_file(path: str, image_base: Optional[int], image_size: Optional[int],
                     keep_all: bool = False) -> Tuple[EmuTrace, Dict, List[str]]:
    """Stream a (possibly huge) Wine log: never holds it in memory. Returns (trace, stats, tail)."""
    from collections import deque
    tail: "deque[str]" = deque(maxlen=6)

    def lines(fh):
        for ln in fh:
            if ln.strip():
                tail.append(ln.strip()[:200])
            yield ln
    try:
        with open(path, errors="replace") as fh:
            t, st = parse_relay(lines(fh), image_base, image_size, keep_all=keep_all)
    except OSError:
        t, st = parse_relay("", image_base, image_size)
    return t, st, list(tail)


def build_inner_command(target: str, workdir: str, timeout: int, channels: str = DEFAULT_CHANNELS,
                        wine: Optional[str] = None, display: Optional[str] = None) -> List[str]:
    """The command run INSIDE the sandbox: init a private prefix, cut the Z: host mapping,
    then run the sample with relay tracing. Everything stays under `workdir`."""
    wine = wine or wine_binary() or "wine"
    prefix = f"{workdir}/prefix"
    q = shlex.quote
    script = (
        (f"export DISPLAY={q(display)}; " if display else "") +
        f"export HOME={q(workdir + '/home')} WINEPREFIX={q(prefix)} "
        f"XDG_RUNTIME_DIR={q(workdir + '/run')} XDG_CACHE_HOME={q(workdir + '/cache')} "
        f"XDG_DATA_HOME={q(workdir + '/data')} XDG_CONFIG_HOME={q(workdir + '/config')} "
        f"WINEDLLOVERRIDES='winemenubuilder.exe=d;mscoree=d;mshtml=d'; "
        f"mkdir -p \"$HOME\" \"$XDG_RUNTIME_DIR\" \"$XDG_CACHE_HOME\" \"$XDG_DATA_HOME\" "
        f"\"$XDG_CONFIG_HOME\"; chmod 700 \"$XDG_RUNTIME_DIR\"; "
        f"chmod 700 /run/user/$(id -u) 2>/dev/null; "
        # prefix init is quiet and logged apart; only the sample is traced
        f"WINEDEBUG=-all {q(wine)} wineboot -u >{q(workdir + '/boot.log')} 2>&1; "
        # the sample must not see the host filesystem through the Z: drive
        f"rm -f {q(prefix)}/dosdevices/z: 2>/dev/null; "
        f"cd {q(workdir)}; "
        f"WINEDEBUG={q(channels)} timeout -k 3 {int(timeout)} {q(wine)} {q(target)}"
    )
    if display:
        # interactive mode: DISPLAY points at a nested X server (Xephyr) started by rpda
        return ["sh", "-c", script]
    return ["xvfb-run", "-a", "sh", "-c", script]


# ------------------------------------------------------------- stale wine / GUI mode
_STALE_NAMES = ("wineserver", "winedevice.exe", "wineboot.exe", "wine-preloader", "wine64-preloader")


def running_wine_processes(proc: str = "/proc") -> List[Tuple[int, str]]:
    """Wine processes already running on this machine (they can break a fresh run)."""
    import os
    out: List[Tuple[int, str]] = []
    try:
        entries = os.listdir(proc)
    except OSError:
        return out
    for e in entries:
        if not e.isdigit():
            continue
        try:
            with open(os.path.join(proc, e, "comm")) as fh:
                name = fh.read().strip()
        except OSError:
            continue
        if any(name.startswith(n[:15]) for n in _STALE_NAMES):
            out.append((int(e), name))
    return sorted(out)


def stale_wine_note(procs: List[Tuple[int, str]]) -> str:
    if not procs:
        return ""
    names = ", ".join(f"{n}({p})" for p, n in procs[:4]) + (" ..." if len(procs) > 4 else "")
    return (f"{len(procs)} Wine process(es) already running on this machine ({names}); stale Wine "
            f"processes can make the run fail or show nothing: stop them with 'pkill wineserver' "
            f"and run again")


def xephyr_binary() -> Optional[str]:
    return shutil.which("Xephyr")


def host_display_available(env: Optional[Dict[str, str]] = None) -> bool:
    import os
    env = os.environ if env is None else env
    return bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))


def gui_available(env: Optional[Dict[str, str]] = None) -> Tuple[bool, str]:
    if not xephyr_binary():
        return False, "Xephyr not installed (nested X server for the interactive mode; apt install xserver-xephyr)"
    if not host_display_available(env):
        return False, "no graphical session (DISPLAY/WAYLAND_DISPLAY unset); the interactive mode needs one"
    return True, ""


X11_DIR = "/tmp/.X11-unix"


def pick_display(sockdir: Optional[str] = None, start: int = 90, exists=None) -> int:
    import os
    sockdir = sockdir or X11_DIR
    exists = exists or os.path.exists
    for n in range(start, start + 100):
        if not exists(f"{sockdir}/X{n}") and not exists(f"/tmp/.X{n}-lock"):
            return n
    raise RuntimeError("no free X display number")


def gui_bwrap_args(display_num: int, sockdir: Optional[str] = None) -> List[str]:
    """Expose ONLY the nested server's socket inside the sandbox (never the user's real X/Wayland)."""
    sock = f"{sockdir or X11_DIR}/X{display_num}"
    return ["--ro-bind", sock, sock]


def xephyr_command(display_num: int, size: str = "1024x768") -> List[str]:
    return [xephyr_binary() or "Xephyr", f":{display_num}", "-screen", size, "-nolisten", "tcp",
            "-title", "rpda sandbox (Wine) - close this window to end the run", "-no-host-grab"]


def wine_cross_notes(stats: Dict, trace: EmuTrace) -> List[str]:
    """Human notes about how trustworthy this run is."""
    notes = []
    n_fix = stats.get("message_counts", {}).get("fixme:ntdll", 0)
    if stats.get("sample_calls", 0) == 0:
        notes.append("no API calls issued from the sample image were recorded (it may have exited at "
                     "once, been blocked, or Wine failed to start it; see the log tail)")
    if any(norm_api(c.api) == "getprocaddress" and any("wine_get" in a.lower() for a in c.args)
           for c in trace.calls):
        notes.append("the sample probed for Wine (wine_get_version): behaviour may differ from Windows")
    if stats.get("message_counts", {}).get("err:module", 0):
        notes.append("Wine could not load some modules (err:module); parts of the run may be missing")
    if n_fix > 50:
        notes.append(f"{n_fix} Wine 'fixme' messages: unimplemented functionality was hit")
    return notes


_BOOT_BROKEN_RE = re.compile(r"err:module:(?:import_dll|loader_init)|status c0000135|c000011f|Unimplemented function|failed to start L")


def wine_boot_broken(text: str) -> str:
    """Non-empty reason when the prefix-init (wineboot) output shows Wine itself cannot load
    its own libraries (broken install, missing wine32, stale wineserver/Xvfb state)."""
    hits = [l.strip() for l in (text or "").splitlines() if _BOOT_BROKEN_RE.search(l)]
    if not hits:
        return ""
    return ("Wine failed to load its own libraries while creating the prefix (" + hits[0][:120] +
            "); the installation or its state looks broken: check wine32/i386, then "
            "'pkill wineserver; pkill Xvfb' and run again")
