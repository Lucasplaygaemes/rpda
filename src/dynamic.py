"""Dynamic verification for rpda (Valgrind memcheck + callgrind, sandboxed).

Goal: take STATIC findings and look for runtime evidence. It never changes
the static threat score; it only attaches evidence/status to each finding
and raises confidence when a runtime error is attributed to the finding.

Status vocabulary (per finding):
  CONFIRMED        runtime error of a compatible kind inside the function
  ERROR_OTHER      runtime error of another kind inside the function
  REACHED_CLEAN    the call site of the suspect API executed, no error
                   (weak: only says the tested inputs did not trigger it)
  FUNCTION_REACHED function executed, call site not proven executed
  NOT_REACHED      function never executed by the scenarios used
                   (says nothing about exploitability)
  NOT_RUN          verification did not run (see reason)
  UNSUPPORTED      binary format/platform cannot be run here
"""
import os
import re
import shutil
import signal
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .config import logger

SANDBOXES = ("auto", "bwrap", "firejail", "docker", "none")
MALWARE_VERDICTS = {"LIKELY_MALWARE", "POSSIBLY_INFECTED", "SUSPICIOUS"}
STATUS_ORDER = ["CONFIRMED", "ERROR_OTHER", "REACHED_CLEAN", "FUNCTION_REACHED",
                "NOT_REACHED", "NOT_RUN", "UNSUPPORTED"]


# ----------------------------------------------------------------- config
@dataclass
class DynamicConfig:
    sandbox: str = "auto"
    allow_unsafe: bool = False          # permit running with no sandbox
    allow_malware: bool = False         # permit running suspicious samples (sandbox required)
    assume_yes: bool = False            # skip interactive confirmation
    timeout: int = 60                   # per valgrind run, seconds
    cpu_limit: int = 120                # RLIMIT_CPU seconds
    file_limit_mb: int = 64             # RLIMIT_FSIZE (caps stdout/stderr/xml)
    max_scenarios: int = 8
    inputs: List[str] = field(default_factory=list)   # seed files; "@@" in args = input path
    args: List[str] = field(default_factory=list)     # extra argv, may contain @@
    mutations: bool = True
    docker_image: str = "rpda-valgrind"
    memory_mb: int = 1024               # docker only
    keep_workdir: bool = False
    wine_gui: bool = False         # PE: run under Wine with a visible window (nested X server) so the user can interact
    also_wine: bool = False        # PE: also run the sample under sandboxed Wine (needs --dynamic-allow-malware for suspicious)
    show_all_data: bool = False    # untruncated dynamic data in reports
    emu_deep: bool = True          # emulation: call suspicious functions when the main run stops early
    emu_max_targets: int = 6
    base_override: Optional[int] = None
    backend: str = "auto"               # auto | valgrind | emulate


@dataclass
class Scenario:
    name: str
    argv: List[str] = field(default_factory=list)
    stdin: Optional[bytes] = None
    file_data: Optional[bytes] = None   # content for @@ substitution


@dataclass
class RunResult:
    scenario: str
    tool: str
    ok: bool
    reason: str = ""
    timed_out: bool = False
    exit_code: Optional[int] = None
    artifact: Optional[str] = None


@dataclass
class MemError:
    kind: str
    what: str
    aux: str
    frames: List[Dict]
    scenario: str = ""

    def freed(self) -> bool:
        return "free'd" in self.aux


# ----------------------------------------------------------------- safety
def check_safety(cfg: DynamicConfig, binary: str, verdict: str,
                 sandbox_resolved: str) -> Tuple[bool, str]:
    """Return (allowed, reason). Pure policy, no side effects."""
    try:
        with open(binary, "rb") as fh:
            magic = fh.read(4)
    except OSError as e:
        return False, f"cannot read binary: {e}"
    if magic != b"\x7fELF":
        return False, "UNSUPPORTED: only native ELF can be run under Valgrind"
    if os.uname().sysname != "Linux":
        return False, "UNSUPPORTED: Linux only"
    if shutil.which("valgrind") is None and sandbox_resolved != "docker":
        return False, "valgrind not installed"
    suspicious = verdict in MALWARE_VERDICTS
    if sandbox_resolved == "none":
        if suspicious:
            return False, "refused: suspicious sample cannot run without a sandbox"
        if not cfg.allow_unsafe:
            return False, ("no sandbox available; pass --dynamic-unsafe to run "
                           "the binary directly on this machine")
    if suspicious and not cfg.allow_malware:
        return False, ("verdict is %s; pass --dynamic-allow-malware to execute "
                       "it inside the sandbox" % verdict)
    return True, ""


def resolve_sandbox(choice: str) -> str:
    if choice != "auto":
        if choice == "none":
            return "none"
        return choice if shutil.which(choice) else "none"
    for name in ("bwrap", "firejail", "docker"):
        if shutil.which(name):
            return name
    return "none"


def sandbox_prefix(kind: str, workdir: str, cfg: DynamicConfig,
                   inner: List[str], extra_bwrap: Optional[List[str]] = None) -> List[str]:
    """Wrap `inner` so it has no network and can write only inside workdir.
    `extra_bwrap`: additional bubblewrap options (e.g. private tmpfs mounts)."""
    if kind == "bwrap":
        return ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--bind", workdir, workdir] + list(extra_bwrap or []) + [
                "--unshare-all", "--die-with-parent", "--new-session",
                "--cap-drop", "ALL"] + inner
    if kind == "firejail":
        return ["firejail", "--quiet", "--net=none", "--noroot", "--nonewprivs",
                "--caps.drop=all", "--seccomp", "--private-tmp",
                "--read-only=/home", "--whitelist=" + workdir] + inner
    if kind == "docker":
        return ["docker", "run", "--rm", "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", f"{cfg.memory_mb}m", "--cpus", "1", "--pids-limit", "128",
                "--tmpfs", "/tmp", "-v", f"{workdir}:{workdir}:rw",
                "-w", workdir, cfg.docker_image] + inner
    return list(inner)


# ----------------------------------------------------------------- scenarios
def build_scenarios(cfg: DynamicConfig) -> List[Scenario]:
    out: List[Scenario] = [Scenario("no-input", list(cfg.args))]
    seeds: List[Tuple[str, bytes]] = []
    for p in cfg.inputs:
        try:
            with open(p, "rb") as fh:
                seeds.append((os.path.basename(p), fh.read(1 << 20)))
        except OSError as e:
            logger.warning(f"dynamic: cannot read input {p}: {e}")
    for name, data in seeds:
        out.append(Scenario(f"seed:{name}", _with_at(cfg.args), data, data))
        if cfg.mutations:
            for mname, mdata in _mutations(data):
                out.append(Scenario(f"{mname}:{name}", _with_at(cfg.args), mdata, mdata))
    if cfg.mutations:
        for mname, mdata in _mutations(b"A"):
            out.append(Scenario(f"{mname}:argv", list(cfg.args) + [mdata.decode("latin-1")[:2000]],
                                mdata, mdata))
    # de-duplicate by (argv, stdin)
    seen, uniq = set(), []
    for s in out:
        key = (tuple(s.argv), s.stdin)
        if key not in seen:
            seen.add(key)
            uniq.append(s)
    return uniq[:max(1, cfg.max_scenarios)]


def _with_at(args: List[str]) -> List[str]:
    return list(args) if "@@" in args else list(args) + ["@@"]


def _mutations(data: bytes) -> List[Tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("long", (data[:16] or b"A") * 300 if len(data) < 16 else data + b"A" * 4096),
        ("fmt", b"%s%s%s%n%x%x\n"),
        ("ints", b"-1\n2147483647\n4294967295\n0\n"),
        ("trunc", data[:max(1, len(data) // 2)]),
    ]


# ----------------------------------------------------------------- runner
def _limits_fn(cfg: DynamicConfig):
    def fn():
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (cfg.cpu_limit, cfg.cpu_limit + 5))
        fsz = cfg.file_limit_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsz, fsz))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    return fn


def run_command(cmd: List[str], cwd: str, stdin: Optional[bytes], cfg: DynamicConfig,
                stdout_path: str, stderr_path: str) -> Tuple[Optional[int], bool, str]:
    """Run with a timeout; kill the whole process group on expiry.
    Returns (exit_code, timed_out, error)."""
    sin = subprocess.DEVNULL
    sin_path = None
    if stdin is not None:
        sin_path = os.path.join(cwd, "stdin.bin")
        with open(sin_path, "wb") as fh:
            fh.write(stdin)
        sin = open(sin_path, "rb")
    try:
        with open(stdout_path, "wb") as so, open(stderr_path, "wb") as se:
            try:
                p = subprocess.Popen(cmd, cwd=cwd, stdin=sin, stdout=so, stderr=se,
                                     start_new_session=True, preexec_fn=_limits_fn(cfg),
                                     env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                          "LANG": "C", "HOME": cwd})
            except (OSError, ValueError) as e:
                return None, False, f"spawn failed: {e}"
            try:
                p.wait(timeout=cfg.timeout)
                return p.returncode, False, ""
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    p.kill()
                p.wait()
                return None, True, "timeout"
    finally:
        if hasattr(sin, "close"):
            sin.close()


# ----------------------------------------------------------------- parsers
def parse_memcheck_xml(text: str, scenario: str = "") -> List[MemError]:
    """Parse Valgrind --xml=yes output. Tolerates truncated files."""
    if not text.strip():
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        # truncated (killed): close the document and retry
        cut = text.rfind("</error>")
        if cut < 0:
            return []
        try:
            root = ET.fromstring(text[:cut + 8] + "</valgrindoutput>")
        except ET.ParseError:
            return []
    errs: List[MemError] = []
    for e in root.iter("error"):
        kind = (e.findtext("kind") or "").strip()
        what = (e.findtext("what") or e.findtext("xwhat/text") or "").strip()
        aux = " ".join((a.text or "").strip() for a in e.iter("auxwhat"))
        aux += " " + " ".join((t.text or "").strip() for t in e.iterfind("xauxwhat/text"))
        frames = []
        stack = e.find("stack")
        if stack is not None:
            for fr in stack.findall("frame"):
                ip = fr.findtext("ip") or "0x0"
                try:
                    ipv = int(ip, 16)
                except ValueError:
                    ipv = 0
                frames.append({"ip": ipv, "obj": fr.findtext("obj") or "",
                               "fn": fr.findtext("fn") or "",
                               "file": fr.findtext("file") or "",
                               "line": fr.findtext("line") or ""})
        errs.append(MemError(kind, what, aux.strip(), frames, scenario))
    return errs


def parse_callgrind(path: str) -> Dict[str, Set[int]]:
    """Executed instruction addresses per object (needs --dump-instr=yes
    --compress-pos=no --compress-strings=no). Includes call sites."""
    execd: Dict[str, Set[int]] = {}
    obj = ""
    expect_callsite = False
    try:
        fh = open(path, "r", errors="replace")
    except OSError:
        return execd
    with fh:
        for line in fh:
            if line.startswith("ob="):
                obj = line[3:].strip()
                continue
            if line.startswith("calls="):
                expect_callsite = True
                continue
            if line[:2] == "0x":
                try:
                    addr = int(line.split(None, 1)[0], 16)
                except ValueError:
                    continue
                execd.setdefault(obj, set()).add(addr)
                expect_callsite = False
    return execd


def calibrate_base(executed: Set[int], static_starts: Iterable[int],
                   page: int = 0x1000) -> Optional[int]:
    """Load base = runtime - static. Votes over (executed - function_start)
    candidates that are page aligned; the winner must beat the runner-up."""
    starts = [s for s in static_starts if s is not None]
    if not executed or not starts:
        return None
    votes: Counter = Counter()
    ex = sorted(executed)
    # candidate bases come from the lowest executed pages
    cands = {(a - (a % page)) - (s - (s % page)) for a in ex[:64] for s in starts[:512]}
    cands = {c for c in cands if c >= 0 and c % page == 0}
    exs = set(executed)
    for c in cands:
        hit = sum(1 for s in starts if (s + c) in exs)
        if hit:
            votes[c] = hit
    if not votes:
        return None
    ranked = votes.most_common(2)
    if len(ranked) == 2 and ranked[0][1] == ranked[1][1]:
        return None
    return ranked[0][0]


def calibrate_error_base(frame_ips: Iterable[int], executed_static: Set[int],
                         page: int = 0x1000) -> Optional[int]:
    """Memcheck frame ips are ABSOLUTE; callgrind addresses are object-relative
    in some Valgrind builds. Find base so that ip-base is an executed address."""
    ips = [i for i in frame_ips if i]
    if not ips or not executed_static:
        return None
    pages = {a - (a % page) for a in executed_static}
    cands = {(ips[0] - (ips[0] % page)) - p for p in pages}
    cands.add(0)
    best: Counter = Counter()
    for c in cands:
        if c < 0:
            continue
        hit = sum(1 for i in ips if (i - c) in executed_static)
        if hit:
            best[c] = hit
    if not best:
        return None
    top = best.most_common(2)
    if len(top) == 2 and top[0][1] == top[1][1]:
        # ambiguous: prefer the non-zero (PIE) candidate only if it is strictly aligned
        return None
    return top[0][0]


# ----------------------------------------------------------------- correlation
KIND_COMPAT = {
    "BUFFER_OVERFLOW": {"InvalidWrite", "InvalidRead"},
    "INTEGER_OVERFLOW": {"InvalidWrite", "InvalidRead"},
    "FORMAT_STRING": {"InvalidRead", "InvalidWrite"},
    "NULL_POINTER": {"InvalidRead", "InvalidWrite"},
    "USE_AFTER_FREE": {"InvalidRead", "InvalidWrite"},
    "DOUBLE_FREE": {"InvalidFree", "MismatchedFree"},
    "UNINITIALIZED_VAR": {"UninitCondition", "UninitValue", "SyscallParam"},
    "MEMORY_LEAK": {"Leak_DefinitelyLost", "Leak_IndirectlyLost", "Leak_PossiblyLost"},
}


def vuln_type_key(v) -> str:
    t = getattr(v, "type", "")
    return (getattr(t, "name", None) or str(t)).upper().replace(" ", "_")


def compatible(v, err: MemError) -> bool:
    key = vuln_type_key(v)
    kinds = KIND_COMPAT.get(key)
    if not kinds or err.kind not in kinds:
        return False
    if key == "USE_AFTER_FREE":
        return err.freed()
    return True


_API_RE = re.compile(r"(?:sym\.imp\.|\b)([A-Za-z_][A-Za-z0-9_]{2,})\s*(?:\(|$|\s)")
_API_NOISE = {"call", "sym", "imp", "int", "char", "void", "return", "sizeof",
              "if", "while", "for", "str", "ptr", "buf", "mov", "lea"}


def extract_apis(line_content: str) -> List[str]:
    seen, out = set(), []
    for m in _API_RE.finditer(line_content or ""):
        n = m.group(1)
        if n.lower() in _API_NOISE or n in seen:
            continue
        seen.add(n)
        out.append(n)
    return out


def determine_status(vuln, func_lo: int, func_hi: int,
                     executed: Optional[Set[int]],
                     callsites: Set[int],
                     errors: List[MemError], err_base: Optional[int],
                     main_obj: Optional[str] = None
                     ) -> Tuple[str, List[str]]:
    """Pure decision in STATIC address space. `executed` is already static
    (object-relative); error frame ips are absolute and are mapped with
    err_base. Only frames from main_obj (if given) can be attributed."""
    ev: List[str] = []
    in_func = []
    if err_base is not None:
        for e in errors:
            for fr in e.frames:
                if main_obj and fr["obj"] != main_obj:
                    continue
                if func_lo <= fr["ip"] - err_base < func_hi:
                    in_func.append(e)
                    break
    for e in in_func:
        if compatible(vuln, e):
            top = e.frames[0] if e.frames else {}
            ev.append(f"memcheck {e.kind}: {e.what} [scenario {e.scenario}]"
                      + (f" at {top.get('fn')}" if top.get('fn') else ""))
            return "CONFIRMED", ev
    if in_func:
        e = in_func[0]
        ev.append(f"memcheck {e.kind} in function (type does not match finding): "
                  f"{e.what} [scenario {e.scenario}]")
        return "ERROR_OTHER", ev
    if executed is None:
        return "NOT_RUN", ["load base could not be calibrated; coverage not mapped"]
    cs_hit = [a for a in callsites if a in executed]
    if cs_hit:
        ev.append(f"call site 0x{min(cs_hit):x} executed, no memory error observed "
                  "(weak evidence: depends on inputs used)")
        return "REACHED_CLEAN", ev
    if any(func_lo <= a < func_hi for a in executed):
        ev.append("function executed; suspect call site not proven executed")
        return "FUNCTION_REACHED", ev
    ev.append("function not executed by the scenarios used")
    return "NOT_REACHED", ev


def triage_tier(status: str) -> str:
    if status in ("CONFIRMED", "ERROR_OTHER"):
        return "T1-runtime-evidence"
    if status in ("REACHED_CLEAN", "FUNCTION_REACHED"):
        return "T2-reachable"
    if status == "NOT_REACHED":
        return "T3-not-exercised"
    return "T4-unverified"


def select_backend(cfg: DynamicConfig, binary: str, results: Dict) -> Tuple[Optional[str], str]:
    """Pick valgrind (ELF) or emulation (PE). Returns (backend|None, reason)."""
    from . import dynamic_emu as E
    try:
        with open(binary, "rb") as fh:
            magic = fh.read(4)
    except OSError as e:
        return None, f"cannot read binary: {e}"
    lang = ((results.get("profile") or {}).get("language") or "").lower()
    want = cfg.backend
    if magic[:2] == b"MZ":
        if want == "valgrind":
            return None, "UNSUPPORTED: Valgrind cannot run PE files (use --dynamic-backend emulate)"
        info = E.pe_info(binary)
        if info["is_dotnet"] or lang == "dotnet":
            if want == "mono":
                from . import dynamic_mono as M
                okm, whym = M.mono_available()
                return ("mono", "") if okm else (None, whym)
            if want == "wine":
                from . import dynamic_wine as W
                okw, whyw = W.wine_available()
                return ("wine", "") if okw else (None, whyw)
            return None, ("UNSUPPORTED: managed .NET assemblies cannot be emulated by Speakeasy; "
                          "choose --dynamic-backend mono (Mono runtime, method trace) or wine "
                          "(needs wine-mono) to run it for real in the sandbox")
        if want == "mono":
            return None, "UNSUPPORTED: the mono backend only handles managed .NET assemblies"
        if not info["valid"]:
            return None, "UNSUPPORTED: malformed PE header"
        if want == "wine":
            from . import dynamic_wine as W
            okw, whyw = W.wine_available()
            return ("wine", "") if okw else (None, whyw)
        if not E.emulator_available():
            return None, "emulator not installed: pip install speakeasy-emulator"
        return "emulate", ""
    if want in ("emulate", "wine", "mono"):
        return None, f"UNSUPPORTED: the {want} backend only handles PE files"
    return "valgrind", ""


# ----------------------------------------------------------------- mixin
def _fa(f):
    """Uniform accessors for FunctionAnalysis dataclass or dict."""
    g = (lambda k, d=None: f.get(k, d)) if isinstance(f, dict) else \
        (lambda k, d=None: getattr(f, k, d))
    return g


def _addr(x) -> Optional[int]:
    try:
        return int(str(x), 16) if not isinstance(x, int) else x
    except (TypeError, ValueError):
        return None


class DynamicMixin:
    _dyn_runner: Optional[Callable] = None   # tests may inject

    def _dyn_callsites(self, api: str) -> Set[int]:
        r2 = getattr(self, "r2", None)
        if r2 is None:
            return set()
        out: Set[int] = set()
        for sym in (f"sym.imp.{api}", f"sym.{api}", api):
            try:
                rows = r2.cmdj(f"axtj @ {sym}") or []
            except Exception:
                rows = []
            for row in rows:
                a = _addr(row.get("from")) if isinstance(row, dict) else None
                if a is not None:
                    out.add(a)
            if out:
                break
        return out

    def run_dynamic_verification(self, results: Dict, cfg: DynamicConfig,
                                 confirm: Optional[Callable[[str], bool]] = None) -> Dict:
        """Run scenarios, attach evidence to findings, return a summary dict
        (also stored in results['dynamic'])."""
        verdict = (results.get("threat_analysis") or {}).get("verdict", "NORMAL")
        kind = resolve_sandbox(cfg.sandbox)
        summary: Dict = {"sandbox": kind, "status": "NOT_RUN", "reason": "",
                         "scenarios": [], "runs": [], "unattributed": [],
                         "base": None, "counts": {}}
        results["dynamic"] = summary
        backend, bwhy = select_backend(cfg, self.binary_path, results)
        summary["backend"] = backend or "none"
        if backend == "mono":
            return self._dyn_run_mono(results, cfg, summary, kind, confirm)
        if backend == "wine":
            return self._dyn_run_wine(results, cfg, summary, kind, confirm, primary=True)
        if backend == "emulate":
            out = self._dyn_run_emulation(results, cfg, summary, kind)
            if cfg.also_wine:
                self._dyn_run_wine(results, cfg, summary, kind, confirm, primary=False)
            return out
        if backend is None and cfg.also_wine and not bwhy.startswith("UNSUPPORTED"):
            # --dynamic-wine must not depend on the emulator being installed
            from . import dynamic_emu as _E
            _pi = _E.pe_info(self.binary_path)
            if _pi["valid"] and not _pi["is_dotnet"]:
                summary["backend"] = "wine"
                out = self._dyn_run_wine(results, cfg, summary, kind, confirm, primary=True)
                if out.get("status") == "DONE":
                    out["reason"] = f"emulation skipped ({bwhy}); Wine run only"
                return out
        if backend is None:
            summary["reason"] = bwhy
            summary["status"] = "UNSUPPORTED" if bwhy.startswith("UNSUPPORTED") else "NOT_RUN"
            self._dyn_mark_all(results, summary["status"], bwhy)
            return summary
        ok, why = check_safety(cfg, self.binary_path, verdict, kind)
        if not ok:
            summary["reason"] = why
            summary["status"] = "UNSUPPORTED" if why.startswith("UNSUPPORTED") else "NOT_RUN"
            self._dyn_mark_all(results, summary["status"], why)
            return summary
        if not cfg.assume_yes and confirm is not None:
            if not confirm(f"Execute {os.path.basename(self.binary_path)} under "
                           f"Valgrind (sandbox={kind})?"):
                summary["reason"] = "declined by user"
                self._dyn_mark_all(results, "NOT_RUN", summary["reason"])
                return summary

        work = tempfile.mkdtemp(prefix="rpda_dyn_")
        try:
            os.chmod(work, 0o700)
            target = os.path.join(work, "target")
            shutil.copy2(self.binary_path, target)
            os.chmod(target, 0o700)
            scenarios = build_scenarios(cfg)
            summary["scenarios"] = [s.name for s in scenarios]
            runner = self._dyn_runner or self._dyn_run_scenario
            errors: List[MemError] = []
            executed: Dict[str, Set[int]] = {}
            for i, sc in enumerate(scenarios):
                sdir = os.path.join(work, f"s{i}")
                os.mkdir(sdir)
                errs, ex, runs = runner(sc, target, sdir, kind, cfg)
                errors.extend(errs)
                summary["runs"].extend(
                    {"scenario": r.scenario, "tool": r.tool, "ok": r.ok,
                     "reason": r.reason, "timed_out": r.timed_out,
                     "exit_code": r.exit_code} for r in runs)
                for o, s in ex.items():
                    executed.setdefault(o, set()).update(s)
            self._dyn_correlate(results, cfg, errors, executed, summary)
        finally:
            if not cfg.keep_workdir:
                shutil.rmtree(work, ignore_errors=True)
            else:
                summary["workdir"] = work
        return summary

    _emu_runner: Optional[Callable] = None   # tests may inject: (path, cfg, work, kind) -> dict
    _emu_deep_runner: Optional[Callable] = None   # (path, cfg, work, kind, targets) -> dict

    def _dyn_run_emulation(self, results: Dict, cfg: DynamicConfig, summary: Dict, kind: str):
        from . import dynamic_emu as E
        emu_kind = kind if kind in ("bwrap", "firejail") else "none"
        summary["sandbox"] = emu_kind
        summary["engine"] = "speakeasy"
        summary["isolation"] = (
            f"emulated (not executed natively); worker process isolated with {emu_kind}"
            if emu_kind != "none" else
            "emulated (not executed natively); worker process limited by rlimits only")
        work = tempfile.mkdtemp(prefix="rpda_emu_")
        try:
            os.chmod(work, 0o700)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(self.binary_path)) or "target.bin"
            target = os.path.join(work, safe)       # keep the real name: samples may check it
            shutil.copy2(self.binary_path, target)
            runner = self._emu_runner or self._emu_subprocess
            data = runner(target, cfg, work, emu_kind)
            summary["runs"] = [{"scenario": "emulation", "tool": "speakeasy",
                                "ok": bool(data.get("report")), "reason": data.get("error", ""),
                                "timed_out": data.get("timed_out", False), "exit_code": None}]
            summary["scenarios"] = ["emulate all entry points"]
            if not data.get("report"):
                summary["status"] = "NOT_RUN"
                summary["reason"] = data.get("error") or "emulator produced no report"
                self._dyn_mark_all(results, "NOT_RUN", summary["reason"])
                return summary
            try:    # keep the raw emulator report for schema debugging
                import json as _j
                d = os.path.expanduser("~/.rpda"); os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "emu_report.json"), "w") as fh:
                    _j.dump(data["report"], fh, indent=1, default=str)
                summary["emu_report_path"] = os.path.join(d, "emu_report.json")
            except Exception:
                pass
            trace = E.parse_speakeasy_report(data["report"])
            source = "report"
            if not trace.calls and data.get("log"):
                logtrace = E.parse_speakeasy_log(data["log"])
                if logtrace.calls:
                    trace, source = logtrace, "log"
                    trace.errors = trace.errors or []
            warn0 = E.coverage_warning(trace)
            deep_info: List[Dict] = []
            if warn0 and cfg.emu_deep and source == "report":
                targets = E.select_call_targets(results.get("functions") or [], cfg.emu_max_targets)
                if targets:
                    try:
                        dd = (self._emu_deep_runner or self._emu_deep_subprocess)(
                            target, cfg, work, emu_kind, targets)
                    except Exception as e:      # a deep-pass failure never breaks the main result
                        dd = {"passes": [], "error": f"{type(e).__name__}: {e}"}
                    segs = E.split_deep_log(dd.get("log", ""))
                    for ps in dd.get("passes", []):
                        if ps.get("report"):
                            sub = E.parse_speakeasy_report(ps["report"])
                            src = "report"
                            if not sub.calls and segs.get(ps["label"]):
                                lt = E.parse_speakeasy_log(segs[ps["label"]])
                                if lt.calls:
                                    sub, src = lt, "log"
                            info_d = E.merge_trace(trace, sub, ps["label"])
                            info_d["source"] = src
                            if not sub.calls:
                                info_d["diag"] = E.deep_diag(ps["report"]) + (
                                    f"; call error: {ps['error']}" if ps.get("error") else "")
                            deep_info.append(info_d)
                        else:
                            deep_info.append({"label": ps.get("label", "?"), "api_calls": 0, "fault": False,
                                              "ok": False, "error": (ps.get("error") or "no report")[:120]})
                    if not dd.get("passes") and dd.get("error"):
                        deep_info.append({"label": "deep", "api_calls": 0, "fault": False,
                                          "ok": False, "error": dd["error"][:120]})
            info = E.pe_info(self.binary_path)
            loaded = data.get("base")
            if loaded is None and isinstance(data.get("report"), dict):
                loaded = E._int(data["report"].get("image_base"))
            delta = (loaded - info["image_base"]) if (loaded is not None
                                                      and info["image_base"] is not None) else 0
            if cfg.base_override is not None and info["image_base"] is not None:
                delta = cfg.base_override - info["image_base"]
            summary["base"] = loaded
            summary["image_base"] = info["image_base"]
            summary["status"] = "DONE"
            if data.get("error"):
                summary["reason"] = "partial: " + data["error"]
            summary["emulation"] = E.summarize_trace(trace, full=cfg.show_all_data)
            summary["emulation"]["source"] = source
            if deep_info:
                good = [d for d in deep_info if d["ok"]]
                extra = sum(d["api_calls"] for d in good)
                summary["emulation"]["deep_passes"] = deep_info
                summary["emulation"]["coverage_warning"] = (
                    f"{warn0}; deep pass: {len(good)}/{len(deep_info)} function(s) called directly, "
                    f"+{extra} API call(s)")
            cap = (((results.get("re_context") or {}).get("program_identity") or {})
                   .get("capability_evidence") or {})
            summary["emulation"]["cross_check"] = E.cross_check(cap, trace)
            if source == "log":
                summary["emulation"]["note"] = ("JSON report schema not recognised "
                    "(keys: %s); trace rebuilt from the emulator log"
                    % ", ".join(sorted(map(str, (data["report"] or {}).keys()))[:12]))
            elif not trace.calls:
                rep = data["report"] or {}
                first = (rep.get("runs") or rep.get("entry_points") or [None])[0]
                fk = sorted(map(str, first.keys()))[:14] if isinstance(first, dict) else []
                summary["emulation"]["note"] = (
                    "no API calls recorded (report keys: %s; first run keys: %s)"
                    % (", ".join(sorted(map(str, rep.keys()))[:12]), ", ".join(fk) or "n/a"))
            counts = self._dyn_correlate_trace(results, E, trace, delta, "emulation")
            summary["counts"] = dict(counts)
        finally:
            if not cfg.keep_workdir:
                shutil.rmtree(work, ignore_errors=True)
        return summary

    def _dyn_correlate_trace(self, results: Dict, E, trace, delta: int, label: str) -> Counter:
        """Attach per-finding status/evidence from an API trace (emulation or Wine)."""
        funcs = results.get("functions") or []
        if isinstance(funcs, dict):
            funcs = list(funcs.values())
        counts: Counter = Counter()
        for f in funcs:
            g = _fa(f)
            lo = _addr(g("address"))
            if lo is None:
                continue
            hi = lo + max(int(g("size") or 0), 1)
            for v in (g("vulnerabilities") or []):
                suspects = {E.norm_api(a) for a in extract_apis(getattr(v, "line_content", ""))}
                st, ev = E.determine_status_emu(v, lo, hi, trace, delta, suspects, vuln_type_key(v))
                v.dynamic_status, v.dynamic_evidence = st, ev
                v.triage = triage_tier(st)
                counts[st] += 1
                notes = getattr(v, "context_notes", None)
                if notes is not None:
                    notes.append(f"dynamic ({label}): {st}")
                if st == "CONFIRMED":
                    v.confidence = max(v.confidence, 0.9)
                    if notes is not None:
                        notes.append(f"confidence raised to >=0.90: suspect API observed in {label}")
        return counts

    def _dyn_run_wine(self, results: Dict, cfg: DynamicConfig, summary: Dict, kind: str,
                      confirm: Optional[Callable[[str], bool]], primary: bool) -> Dict:
        """Execute the PE under sandboxed Wine and trace API calls (see dynamic_wine)."""
        import dataclasses
        from . import dynamic_emu as E
        from . import dynamic_wine as W
        verdict = (results.get("threat_analysis") or {}).get("verdict", "NORMAL")
        blk: Dict = {"status": "NOT_RUN", "reason": ""}
        summary["wine"] = blk

        def refuse(status: str, why: str):
            blk["status"], blk["reason"] = status, why
            if primary:
                summary["status"], summary["reason"] = status, why
                self._dyn_mark_all(results, status, why)
            return summary

        info = E.pe_info(self.binary_path)
        dotnet_wine = bool(info["valid"] and info["is_dotnet"] and cfg.backend == "wine")
        if not info["valid"] or (info["is_dotnet"] and not dotnet_wine):
            return refuse("UNSUPPORTED", "UNSUPPORTED: Wine backend needs a native PE "
                                         "(for .NET choose --dynamic-backend wine or mono explicitly)")
        if dotnet_wine:
            import glob as _glob
            if not _glob.glob("/usr/share/wine/mono/*.msi") and not _glob.glob("/opt/wine*/share/wine/mono/*.msi"):
                return refuse("NOT_RUN", "wine-mono not found (/usr/share/wine/mono/*.msi): install it "
                                         "(apt install wine-mono or download it) to run .NET under Wine")
        okw, whyw = W.wine_available()
        if not okw:
            return refuse("NOT_RUN", whyw)
        suspicious = verdict in MALWARE_VERDICTS
        if suspicious and not cfg.allow_malware:
            return refuse("NOT_RUN", f"verdict is {verdict}; pass --dynamic-allow-malware to execute it "
                                     f"under Wine (inside the sandbox; a disposable VM is safer for real malware)")
        if kind == "docker":
            return refuse("UNSUPPORTED", "UNSUPPORTED: the Wine backend supports bwrap or firejail, not docker")
        if kind == "none":
            if suspicious:
                return refuse("NOT_RUN", "refused: a suspicious sample cannot run under Wine without a sandbox")
            if not cfg.allow_unsafe:
                return refuse("NOT_RUN", "no sandbox available for Wine; pass --dynamic-unsafe to run it "
                                         "directly on this machine (trusted binaries only)")
        gui = bool(cfg.wine_gui)
        if gui:
            if kind != "bwrap":
                return refuse("NOT_RUN", "the interactive Wine mode needs the bwrap sandbox "
                                         "(it exposes only a nested X server to the sample)")
            okg, whyg = W.gui_available()
            if not okg:
                return refuse("NOT_RUN", whyg)
        if not cfg.assume_yes and confirm is not None:
            what = "INTERACTIVELY (a window will open; you control the program)" if gui else "under Wine"
            if not confirm(f"EXECUTE {os.path.basename(self.binary_path)} {what} (sandbox={kind}, "
                           f"real execution, Wine is not a security boundary)?"):
                return refuse("NOT_RUN", "declined by user")
        stale = W.stale_wine_note(W.running_wine_processes())

        work = tempfile.mkdtemp(prefix="rpda_wine_")
        xeph = None
        try:
            os.chmod(work, 0o700)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(self.binary_path)) or "target.exe"
            target = os.path.join(work, safe)
            shutil.copy2(self.binary_path, target)
            run_timeout = max(cfg.timeout, 300) if gui else cfg.timeout
            disp_num, extra = None, W.sandbox_extra_args()
            if gui:
                import subprocess as _sp
                import time as _time
                disp_num = W.pick_display()
                xeph = _sp.Popen(W.xephyr_command(disp_num), stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
                sock = f"{W.X11_DIR}/X{disp_num}"
                for _ in range(50):
                    if os.path.exists(sock) or xeph.poll() is not None:
                        break
                    _time.sleep(0.1)
                if xeph.poll() is not None or not os.path.exists(sock):
                    return refuse("NOT_RUN", "could not start the nested X server (Xephyr)")
                extra = extra + W.gui_bwrap_args(disp_num)
            inner = W.build_inner_command(target, work, run_timeout, wine=W.wine_binary(),
                                          display=(f":{disp_num}" if gui else None))
            cmd = sandbox_prefix(kind, work, cfg, inner, extra_bwrap=extra)
            # prefix init + sample run; +relay logs are big and wine is CPU-hungry, so lift the
            # generic caps (applied OUTSIDE the sandbox, they cannot be raised from inside it)
            c2 = dataclasses.replace(cfg, timeout=run_timeout + 150, file_limit_mb=max(cfg.file_limit_mb, 2048),
                                     cpu_limit=max(cfg.cpu_limit, run_timeout + 300))
            code, timed, err = run_command(cmd, work, None, c2, os.path.join(work, "wine.out"),
                                           os.path.join(work, "wine.err"))
            base = cfg.base_override if cfg.base_override is not None else info["image_base"]
            errf = os.path.join(work, "wine.err")
            trace, stats, tail = W.parse_relay_file(errf, base, info["image_size"], keep_all=cfg.show_all_data)
            try:    # keep the start of the raw log + the prefix-init log for debugging
                d = os.path.expanduser("~/.rpda"); os.makedirs(d, exist_ok=True)
                lp = os.path.join(d, "wine_last.log")
                with open(errf, "rb") as src, open(lp, "wb") as dst:
                    dst.write(src.read(20 << 20))
                blk["log_path"] = lp
            except OSError:
                pass
            boot_tail = []
            boot_full = ""
            try:
                with open(os.path.join(work, "boot.log"), errors="replace") as fh:
                    boot_full = fh.read(200000)
                boot_tail = [l.strip()[:200] for l in boot_full.splitlines() if l.strip()][-6:]
            except OSError:
                pass
            blk.update(E.summarize_trace(trace, full=cfg.show_all_data))
            blk["status"] = "DONE"
            blk["source"] = "wine +relay"
            blk["stats"] = {k: stats[k] for k in ("total_calls", "sample_calls", "threads")}
            blk["messages"] = stats["messages"] if cfg.show_all_data else stats["messages"][:8]
            blk["message_counts"] = stats["message_counts"]
            blk["notes"] = W.wine_cross_notes(stats, trace)
            blk["wine_binary"] = W.wine_identity()
            if dotnet_wine:
                blk["notes"].append(".NET under wine-mono: managed code is JIT-compiled outside the PE image, so few "
                                    "calls are attributed to the program; use the mono backend for method names")
            if stale:
                blk["notes"].insert(0, stale)
            if gui:
                blk["gui"] = True
                blk["notes"].append("interactive session: the API trace covers what you did in the window; "
                                    "nothing you did not trigger is observed")
            blk["timed_out"] = bool(timed) or code == 124
            blk["exit_code"] = code
            broken = W.wine_boot_broken(boot_full)
            if broken and not trace.calls:
                # Wine could not even start the sample: the empty results are about Wine, not the program
                blk["wine_broken"] = broken
                blk["notes"].insert(0, broken)
                blk["boot_tail"] = boot_tail
            elif broken:
                # prefix-init (wineboot) complained about its helper processes, yet the sample ran: informational
                blk["notes"].append(f"prefix initialisation printed Wine errors, but the sample ran "
                                    f"({len(trace.calls)} call(s) recorded); informational")
                blk["boot_tail"] = boot_tail
            if code == 124:
                blk["notes"].append(f"run ended by the {run_timeout}s timeout (normal for GUI/idle programs); "
                                    f"raise --dynamic-timeout to observe longer")
            if err:
                blk["notes"].append(f"runner: {err}")
            if not trace.calls:
                blk["log_tail"] = tail
                blk["boot_tail"] = boot_tail
            cap = (((results.get("re_context") or {}).get("program_identity") or {})
                   .get("capability_evidence") or {})
            blk["cross_check"] = E.cross_check(cap, trace)
            blk["sandbox"] = kind
            blk["isolation"] = (f"REAL execution under Wine inside {kind} (no network, read-only root, "
                                f"Z: drive removed, throw-away prefix); Wine is not a security boundary")
            if primary:
                summary["sandbox"] = kind
                summary["engine"] = "wine"
                summary["isolation"] = blk["isolation"]
                summary["scenarios"] = ["wine run"]
                summary["status"] = "DONE"
                summary["runs"] = [{"scenario": "wine", "tool": "wine", "ok": bool(trace.calls),
                                    "reason": "; ".join(blk["notes"])[:200], "timed_out": blk["timed_out"],
                                    "exit_code": code}]
                delta = (cfg.base_override - info["image_base"]) if (
                    cfg.base_override is not None and info["image_base"] is not None) else 0
                counts = self._dyn_correlate_trace(results, E, trace, delta, "wine")
                summary["counts"] = dict(counts)
        finally:
            if xeph is not None:
                try:
                    xeph.terminate()
                    xeph.wait(timeout=5)
                except Exception:
                    try:
                        xeph.kill()
                    except Exception:
                        pass
            if not cfg.keep_workdir:
                shutil.rmtree(work, ignore_errors=True)
        return summary

    def _dyn_run_mono(self, results: Dict, cfg: DynamicConfig, summary: Dict, kind: str,
                      confirm: Optional[Callable[[str], bool]]) -> Dict:
        """Execute a managed .NET assembly under Mono in the sandbox with method tracing (experimental)."""
        import dataclasses
        from . import dynamic_emu as E
        from . import dynamic_mono as M
        verdict = (results.get("threat_analysis") or {}).get("verdict", "NORMAL")
        blk: Dict = {"status": "NOT_RUN", "reason": ""}
        summary["mono"] = blk

        def refuse(status: str, why: str):
            blk["status"], blk["reason"] = status, why
            summary["status"], summary["reason"] = status, why
            self._dyn_mark_all(results, status, why)
            return summary

        okm, whym = M.mono_available()
        if not okm:
            return refuse("NOT_RUN", whym)
        suspicious = verdict in MALWARE_VERDICTS
        if suspicious and not cfg.allow_malware:
            return refuse("NOT_RUN", f"verdict is {verdict}; pass --dynamic-allow-malware to execute it "
                                     f"under Mono (inside the sandbox; a disposable VM is safer for real malware)")
        if kind == "docker":
            return refuse("UNSUPPORTED", "UNSUPPORTED: the Mono backend supports bwrap or firejail, not docker")
        if kind == "none":
            if suspicious:
                return refuse("NOT_RUN", "refused: a suspicious sample cannot run under Mono without a sandbox")
            if not cfg.allow_unsafe:
                return refuse("NOT_RUN", "no sandbox available for Mono; pass --dynamic-unsafe to run it "
                                         "directly on this machine (trusted binaries only)")
        if not cfg.assume_yes and confirm is not None:
            if not confirm(f"EXECUTE {os.path.basename(self.binary_path)} under Mono (sandbox={kind}, real "
                           f"execution, Mono is not a security boundary)?"):
                return refuse("NOT_RUN", "declined by user")
        work = tempfile.mkdtemp(prefix="rpda_mono_")
        try:
            os.chmod(work, 0o700)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(self.binary_path)) or "target.exe"
            target = os.path.join(work, safe)
            shutil.copy2(self.binary_path, target)
            inner = M.build_inner_command(target, work, cfg.timeout, mono=M.mono_binary())
            cmd = sandbox_prefix(kind, work, cfg, inner)
            c2 = dataclasses.replace(cfg, timeout=cfg.timeout + 60, file_limit_mb=max(cfg.file_limit_mb, 2048),
                                     cpu_limit=max(cfg.cpu_limit, cfg.timeout + 120))
            outf, errf = os.path.join(work, "mono.out"), os.path.join(work, "mono.err")
            code, timed, err = run_command(cmd, work, None, c2, outf, errf)
            parsed = M.parse_mono_files([errf, outf])
            try:
                d = os.path.expanduser("~/.rpda"); os.makedirs(d, exist_ok=True)
                lp = os.path.join(d, "mono_last.log")
                with open(lp, "wb") as dst:
                    for p in (errf, outf):
                        try:
                            with open(p, "rb") as src:
                                dst.write(src.read(10 << 20))
                        except OSError:
                            pass
                blk["log_path"] = lp
            except OSError:
                pass
            top = sorted(parsed["methods"].items(), key=lambda kv: -kv[1])
            blk.update({
                "status": "DONE", "source": "mono --trace=program", "mono_binary": M.mono_identity(),
                "isolation": (f"REAL execution under Mono inside {kind} (no network, read-only root, throw-away HOME); "
                              f"Mono is not a security boundary"),
                "methods_total": len(parsed["order"]),
                "top_methods": top[: (200 if cfg.show_all_data else 25)],
                "timeline": parsed["order"][: (500 if cfg.show_all_data else 40)],
                "dllimports": parsed["dllimports"], "assemblies": parsed["assemblies"][:60],
                "behaviors": M.detect_behaviors(parsed, 50 if cfg.show_all_data else 3),
                "exit_code": code, "timed_out": bool(timed) or code == 124, "log_lines": parsed["lines"],
                "notes": M.mono_notes(parsed, code) + ([f"runner: {err}"] if err else []),
            })
            blk["inconclusive"] = bool(code not in (0, 124, None) and len(parsed["order"]) < 20)
            summary["inconclusive"] = blk["inconclusive"]
            summary["status"] = "DONE"
            summary["backend"] = "mono"
            summary["engine"] = "mono"
            summary["isolation"] = blk["isolation"]
            summary["scenarios"] = ["mono run"]
            summary["runs"] = [{"scenario": "mono", "tool": "mono", "ok": bool(parsed["order"]),
                                "calls": len(parsed["order"])}]
            summary["reason"] = ""
        finally:
            if not cfg.keep_workdir:
                shutil.rmtree(work, ignore_errors=True)
        return summary

    def _emu_deep_subprocess(self, target: str, cfg: DynamicConfig, work: str, emu_kind: str,
                             targets: List[int]) -> Dict:
        import json as _json
        import sys as _sys
        tfile = os.path.join(work, "targets.json")
        out = os.path.join(work, "deep.json")
        with open(tfile, "w") as fh:
            _json.dump([int(x) for x in targets], fh)
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dynamic_emu.py")
        inner = [_sys.executable, "-I", script, target, out, str(max(5, cfg.timeout - 5)), tfile]
        cmd = sandbox_prefix(emu_kind, work, cfg, inner)
        run_command(cmd, work, None, cfg, os.path.join(work, "deep.out"), os.path.join(work, "deep.err"))
        logtxt = ""
        for fn in ("deep.err", "deep.out"):
            try:
                with open(os.path.join(work, fn), errors="replace") as fh:
                    logtxt += fh.read(600000) + "\n"
            except OSError:
                pass
        try:
            with open(out) as fh:
                res = _json.load(fh)
        except (OSError, ValueError):
            return {"passes": [], "error": "deep pass produced no result", "log": logtxt}
        res["log"] = logtxt
        try:    # raw deep reports next to the main one, for schema debugging
            d = os.path.expanduser("~/.rpda"); os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "emu_deep.json"), "w") as fh:
                _json.dump({k: v for k, v in res.items() if k != "log"}, fh, indent=1, default=str)
        except Exception:
            pass
        return res

    def _emu_subprocess(self, target: str, cfg: DynamicConfig, work: str, emu_kind: str) -> Dict:
        import json as _json
        import sys as _sys
        out = os.path.join(work, "report.json")
        # Run the worker as a standalone script in isolated mode (-I): importing
        # the rpda package would open reverse_analysis.log (read-only inside the
        # sandbox) and put src/ on sys.path where it could shadow modules.
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dynamic_emu.py")
        inner = [_sys.executable, "-I", script, target, out, str(max(5, cfg.timeout - 5))]
        cmd = sandbox_prefix(emu_kind, work, cfg, inner)
        code, timed, err = run_command(cmd, work, None, cfg, os.path.join(work, "emu.out"),
                                       os.path.join(work, "emu.err"))
        data: Dict = {"timed_out": timed}
        logtxt = ""
        for fn in ("emu.err", "emu.out"):
            try:
                with open(os.path.join(work, fn), errors="replace") as fh:
                    logtxt += fh.read(400000) + "\n"
            except OSError:
                pass
        data["log"] = logtxt
        try:
            with open(out) as fh:
                data.update(_json.load(fh))
        except (OSError, ValueError):
            tail = ""
            try:
                with open(os.path.join(work, "emu.err"), errors="replace") as fh:
                    lines = [l.strip() for l in fh.read().splitlines() if l.strip()]
                    tail = lines[-1][:200] if lines else ""
            except OSError:
                pass
            data["error"] = err or ("timeout" if timed else f"worker failed (exit {code}) {tail}".strip())
        return data

    # -- one scenario: callgrind (coverage) then memcheck (errors)
    def _dyn_run_scenario(self, sc: Scenario, target: str, sdir: str, kind: str,
                          cfg: DynamicConfig):
        runs: List[RunResult] = []
        argv = []
        if sc.file_data is not None and "@@" in sc.argv:
            fpath = os.path.join(sdir, "input.bin")
            with open(fpath, "wb") as fh:
                fh.write(sc.file_data)
            argv = [fpath if a == "@@" else a for a in sc.argv]
        else:
            argv = [a for a in sc.argv if a != "@@"]
        # docker/bwrap need the paths to exist inside the sandbox: all under workdir
        work = os.path.dirname(sdir)
        cg_out = os.path.join(sdir, "cg.out")
        xml_out = os.path.join(sdir, "mc.xml")
        base_vg = ["valgrind", "--vgdb=no", "-q"]
        jobs = [
            ("callgrind", base_vg + ["--tool=callgrind", f"--callgrind-out-file={cg_out}",
                                    "--dump-instr=yes", "--dump-line=no",
                                    "--compress-strings=no", "--compress-pos=no"]),
            ("memcheck", base_vg + ["--tool=memcheck", "--xml=yes", f"--xml-file={xml_out}",
                                   "--error-limit=no", "--track-origins=yes",
                                   "--leak-check=full", "--show-leak-kinds=definite",
                                   "--num-callers=24"]),
        ]
        errs: List[MemError] = []
        ex: Dict[str, Set[int]] = {}
        for tool, vg in jobs:
            cmd = sandbox_prefix(kind, work, cfg, vg + [target] + argv)
            code, timed, err = run_command(cmd, sdir, sc.stdin, cfg,
                                           os.path.join(sdir, f"{tool}.out"),
                                           os.path.join(sdir, f"{tool}.err"))
            art = cg_out if tool == "callgrind" else xml_out
            have = os.path.exists(art) and os.path.getsize(art) > 0
            runs.append(RunResult(sc.name, tool, have, err or ("" if have else
                        "valgrind produced no output"), timed, code, art if have else None))
            if not have:
                continue
            if tool == "callgrind":
                ex = parse_callgrind(art)
            else:
                with open(art, "r", errors="replace") as fh:
                    errs = parse_memcheck_xml(fh.read(), sc.name)
        return errs, ex, runs

    def _dyn_mark_all(self, results: Dict, status: str, reason: str):
        for f in results.get("functions") or []:
            for v in (_fa(f)("vulnerabilities") or []):
                v.dynamic_status = status
                v.dynamic_evidence = [reason]
                v.triage = triage_tier(status)

    def _dyn_correlate(self, results, cfg, errors, executed, summary):
        funcs = results.get("functions") or []
        if isinstance(funcs, dict):
            funcs = list(funcs.values())
        starts = [a for a in (_addr(_fa(f)("address")) for f in funcs) if a is not None]
        # main object = the one with most calibrated hits
        base, main_obj, ex_main = cfg.base_override, None, None
        if base is not None:
            main_obj = max(executed, key=lambda o: len(executed[o]), default=None)
            ex_main = executed.get(main_obj) if main_obj else None
        else:
            best = (0, None, None, None)
            for o, s in executed.items():
                b = calibrate_base(s, starts)
                if b is None:
                    continue
                hits = sum(1 for a in starts if (a + b) in s)
                if hits > best[0]:
                    best = (hits, o, b, s)
            _, main_obj, base, ex_main = best
        summary["base"] = base
        summary["main_object"] = main_obj
        exec_static = ({a - (base or 0) for a in ex_main} if ex_main is not None
                       and base is not None else None)
        err_base = None
        if exec_static is not None:
            ips = [fr["ip"] for e in errors for fr in e.frames if fr["obj"] == main_obj]
            err_base = cfg.base_override if cfg.base_override is not None \
                else calibrate_error_base(ips, exec_static)
            if err_base is None and not ips:
                err_base = 0
        summary["error_base"] = err_base
        if ex_main is None and not any(r["ok"] for r in summary["runs"]):
            summary["status"] = "NOT_RUN"
            summary["reason"] = "valgrind produced no usable output"
            self._dyn_mark_all(results, "NOT_RUN", summary["reason"])
            return
        summary["status"] = "DONE"
        b = err_base or 0
        claimed: List[MemError] = []
        counts: Counter = Counter()
        for f in funcs:
            g = _fa(f)
            lo = _addr(g("address"))
            size = g("size") or 0
            vulns = g("vulnerabilities") or []
            if lo is None:
                continue
            hi = lo + max(int(size), 1)
            for v in vulns:
                apis = extract_apis(getattr(v, "line_content", ""))
                cs: Set[int] = set()
                for api in apis[:4]:
                    cs |= {a for a in self._dyn_callsites(api) if lo <= a < hi}
                # errors are compared in static space via base
                st, ev = determine_status(v, lo, hi, exec_static, cs, errors, err_base, main_obj)
                v.dynamic_status, v.dynamic_evidence = st, ev
                v.triage = triage_tier(st)
                counts[st] += 1
                notes = getattr(v, "context_notes", None)
                if notes is not None:
                    notes.append(f"dynamic: {st}")
                if st == "CONFIRMED":
                    v.confidence = max(v.confidence, 0.9)
                    if notes is not None:
                        notes.append("confidence raised to >=0.90 by runtime evidence")
                    claimed.extend(e for e in errors
                                   if any(fr["obj"] == main_obj and lo <= fr["ip"] - b < hi
                                          for fr in e.frames))
        claimed_ids = {id(e) for e in claimed}
        for e in errors:
            if id(e) in claimed_ids:
                continue
            top = next((fr for fr in e.frames if fr["obj"] == main_obj), None) \
                or (e.frames[0] if e.frames else {})
            summary["unattributed"].append({
                "kind": e.kind, "what": e.what, "scenario": e.scenario,
                "fn": top.get("fn", ""), "obj": top.get("obj", ""),
                "static_addr": (top["ip"] - b) if top.get("obj") == main_obj
                               and top.get("ip") and err_base is not None else None})
        summary["counts"] = dict(counts)
