"""Background analysis jobs for the TUI 'new workspace' flow.

Each job is a separate OS process running the normal rpda CLI (so the UI never
shares the GIL with the analysis and any CLI option can be used). The report is
saved to the local DB by the CLI; the TUI then loads it as a cold workspace.
No textual dependency: fully testable.
"""
import hashlib
import os
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

# (key, label, flags, depends_on)
FLAG_SPECS: List[Dict] = [
    {"key": "dynamic", "label": "Dynamic verification (Valgrind / emulation)",
     "flags": ["--dynamic-verify", "--dynamic-yes"], "group": "dynamic"},
    {"key": "dyn_unsafe", "label": "   allow running with NO sandbox (unsafe)",
     "flags": ["--dynamic-unsafe"], "group": "dynamic", "needs": "dynamic"},
    {"key": "dyn_malware", "label": "   allow suspicious samples (sandbox required)",
     "flags": ["--dynamic-allow-malware"], "group": "dynamic", "needs": "dynamic"},
    {"key": "dyn_nomut", "label": "   no input mutations",
     "flags": ["--dynamic-no-mutations"], "group": "dynamic", "needs": "dynamic"},
    {"key": "dyn_wine", "label": "   also run under sandboxed Wine (real execution, PE)",
     "flags": ["--dynamic-wine"], "group": "dynamic", "needs": "dynamic"},
    {"key": "dyn_wine_gui", "label": "   Wine with a visible window (interactive, GUI programs)",
     "flags": ["--dynamic-wine-gui"], "group": "dynamic", "needs": "dynamic"},
    {"key": "show_all", "label": "Show all data (no truncation in reports)",
     "flags": ["--show-all-data"], "group": "report"},
    {"key": "explain", "label": "Explain verdict (printed to the job log)",
     "flags": ["--explain"], "group": "report"},
    {"key": "gen_yara", "label": "Generate YARA rule", "flags": ["--gen-yara"], "group": "artifacts"},
    {"key": "gen_harnesses", "label": "Generate fuzz harnesses",
     "flags": ["--gen-harnesses"], "group": "artifacts"},
    {"key": "ghidra", "label": "Export Ghidra script", "flags": ["--ghidra"], "group": "artifacts"},
    {"key": "llm", "label": "LLM verification (-L)", "flags": ["--llm"], "group": "llm"},
    {"key": "include_suppressed", "label": "Do not suppress benign findings",
     "flags": ["--no-suppress"], "group": "analysis"},
    {"key": "no_threat", "label": "Skip threat classification", "flags": ["--no-threat"], "group": "analysis"},
    {"key": "no_playbooks", "label": "Skip playbooks", "flags": ["--no-playbooks"], "group": "analysis"},
    {"key": "no_decrypt", "label": "Skip auto-decrypt", "flags": ["--no-decrypt"], "group": "analysis"},
    {"key": "no_attack_chain", "label": "Skip attack chain", "flags": ["--no-attack-chain"],
     "group": "analysis"},
]
MODES = ["auto", "malware", "explore", "analytic"]
LIMITS = ["default", "generous", "unlimited"]
BACKENDS = ["auto", "valgrind", "emulate", "wine", "mono"]

# Not allowed in a background job: they change what the process does entirely
# or would prevent the TUI from loading the result.
BLOCKED = {"--batch", "--show", "--history", "--history-limit", "--search",
           "--search-ioc", "--search-family", "--worktime", "--no-save", "--compare",
           "--emulate"}


def sanitize_extra(text: str) -> Tuple[List[str], List[str]]:
    """shlex-split free-text args; drop blocked flags. Returns (args, warnings)."""
    warnings: List[str] = []
    try:
        toks = shlex.split(text or "")
    except ValueError as e:
        return [], [f"cannot parse extra arguments: {e}"]
    out: List[str] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        flag = t.split("=", 1)[0]
        if flag == "--tui":
            pass   # a finished background analysis always opens as a workspace
        elif flag in BLOCKED:
            warnings.append(f"ignored {flag} (not allowed in a background analysis)")
            # drop its value too when it takes one and was given separately
            if flag in ("--search", "--search-ioc", "--search-family", "--show", "--compare",
                        "--emulate", "--history-limit") and "=" not in t:
                i += 1
        else:
            out.append(t)
        i += 1
    return out, warnings


def build_command(path: str, selected: Sequence[str] = (), choices: Optional[Dict] = None,
                  extra_text: str = "", output_dir: str = "./analysis_output",
                  python: Optional[str] = None, pkg: Optional[str] = None
                  ) -> Tuple[List[str], List[str]]:
    """Return (argv, warnings)."""
    choices = choices or {}
    pkg = pkg or (__package__ or "src").split(".")[0]
    sel = set(selected)
    args: List[str] = [path, "-o", output_dir]
    warnings: List[str] = []
    mode = choices.get("mode") or "auto"
    if mode in MODES and mode != "auto":
        args += ["--mode", mode]
    limits = choices.get("limits") or "default"
    if limits in LIMITS and limits != "default":
        args += ["--limits", limits]
    try:
        mf = int(choices.get("max_functions") or 0)
    except (TypeError, ValueError):
        mf = 0
        warnings.append("max functions is not a number; ignored")
    if mf > 0:
        args += ["--max-functions", str(mf)]
    for spec in FLAG_SPECS:
        if spec["key"] not in sel:
            continue
        if spec.get("needs") and spec["needs"] not in sel:
            continue
        args += spec["flags"]
    if "dynamic" in sel:
        be = choices.get("dynamic_backend") or "auto"
        if be in BACKENDS and be != "auto":
            args += ["--dynamic-backend", be]
        dargs = (choices.get("dynamic_args") or "").strip()
        if dargs:
            args += ["--dynamic-args", dargs]
        for f in shlex.split(choices.get("dynamic_inputs") or ""):
            args += ["--dynamic-input", f]
    extra, w = sanitize_extra(extra_text)
    warnings += w
    args += extra
    py = python or sys.executable
    code = (f"import sys; sys.argv[0]='rpda'; "
            f"from {pkg}.cli import main; main()")
    return [py, "-c", code] + args, warnings


def project_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def file_sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


@dataclass
class AnalysisJob:
    path: str
    cmd: List[str]
    cwd: str
    log_path: str
    mode: str = "auto"
    options: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    started: float = 0.0
    ended: float = 0.0
    proc: Optional[subprocess.Popen] = None
    cancelled: bool = False
    reported: bool = False
    start_error: str = ""
    result_note: str = ""

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    def start(self) -> None:
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        try:
            log = open(self.log_path, "wb")
            try:
                self.proc = subprocess.Popen(
                    self.cmd, cwd=self.cwd, stdin=subprocess.DEVNULL, stdout=log,
                    stderr=subprocess.STDOUT, start_new_session=True)
            finally:
                log.close()
            self.started = time.time()
        except (OSError, ValueError) as e:
            self.start_error = str(e)
            self.started = self.ended = time.time()

    def status(self) -> str:
        if self.start_error:
            return "failed"
        if self.proc is None:
            return "pending"
        rc = self.proc.poll()
        if rc is None:
            return "running"
        if not self.ended:
            self.ended = time.time()
        if self.cancelled:
            return "cancelled"
        return "done" if rc == 0 else "failed"

    def elapsed(self) -> float:
        return (self.ended or time.time()) - (self.started or time.time())

    def cancel(self, grace: float = 3.0) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        self.cancelled = True
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        t0 = time.time()
        while self.proc.poll() is None and time.time() - t0 < grace:
            time.sleep(0.05)
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                self.proc.kill()
            self.proc.wait()

    def tail(self, n: int = 15) -> List[str]:
        try:
            with open(self.log_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 16384))
                data = fh.read().decode("utf-8", "replace")
        except OSError:
            return []
        return data.splitlines()[-n:]

    def sha256(self) -> Optional[str]:
        return file_sha256(self.path)


class JobManager:
    def __init__(self, max_parallel: int = 2):
        self.jobs: List[AnalysisJob] = []
        self.max_parallel = max_parallel

    def running(self) -> List[AnalysisJob]:
        return [j for j in self.jobs if j.status() == "running"]

    def add(self, job: AnalysisJob) -> Tuple[bool, str]:
        if len(self.running()) >= self.max_parallel:
            return False, f"{self.max_parallel} analyses already running; wait or cancel one"
        self.jobs.append(job)
        job.start()
        if job.start_error:
            return False, f"could not start: {job.start_error}"
        return True, ""

    def reap(self) -> List[AnalysisJob]:
        """Jobs that finished since the last call (each returned once)."""
        out = []
        for j in self.jobs:
            if not j.reported and j.status() in ("done", "failed", "cancelled"):
                j.reported = True
                out.append(j)
        return out

    def cancel_all(self) -> None:
        for j in self.running():
            j.cancel(grace=1.0)
