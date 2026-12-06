"""Interactive TUI for rpda analysis results.
Fixes applied (T1-T14 + editor integration):
  - T1: query_one in modal → push_screen with callback (dismiss(value))
  - T2: Ctrl+Shift+X → simple letters (K, L, N, V, G, H, J, S, X, R, E)
  - T3: cursor_node.data read at action time
  - T4: CSS App.<layout> + add_class on App
  - T5: escape() in binary strings
  - T6: markdown italic instead of [dim]
  - T7: line numbers visible in pseudocode
  - T9: check_action disables bindings in modal
  - T10: BINDINGS only
  - T12: _PANE_ORDER = focusable widgets, focus walk-up
  - T14: _export_dir() builds subdirectory <name>_sha12/
  - T16: xrefs warns when call_graph unavailable
  - Editor: O/I integration with a2/$EDITOR + lowercase aliases
  - Import: dedent of action_import_from_editor (was nested — bug)
  - Suspend: refresh + refocus after suspend() to restore keypress
  - Disasm split pane (v) + Hex modal (B)
  - P2: Sidebar ASM/HEX (4th column), scroll-sync, resize, editor D
  - P2.1: FocusableStatic (can_focus is a class attribute, not a kwarg)
  - 15e: Individual panes (1-5/X), layouts (sidebar/bottom-v/bottom-h/focus),
          duplicated asm/hex panels (sidebar + stack), Z scratch editor
  - 15e.1: CSS without :not() — Textual CSS only accepts fixed pseudo-classes
  - 15e.2: CSS without grid-column: N / span M — Textual doesn't support shorthand;
            focus mode uses grid-columns="0 1fr 0 0" via Python
  - 15e.3 (patches 1-5):
      P1: notify without "[/]" (Rich MarkupError)
      P2: dynamic columns (1fr when center is hidden)
      P3: exit focus mode when turning a pane on
      P4: _focused_pane_name via ID map
      P5: MITRE at the top of the IOC pane + re-render after layout
  - 15e.4 (patches 6-9 — grid-columns only + refresh):
      P6: grid always 4x1 — hiding via grid_columns="0", not display
      P7: _update_ioc_pane uses .refresh(layout=True)
      P8: CSS without display:none rules for grid panes; overflow:hidden
      P9: _on_pt_scroll skips panels with display=False
  - Onda 17 (TUI busca + all functions):
      B1: _prepare_session appends unscored functions to ranking (score 0)
      B2: _build_tree splits "START HERE (N) #1..#N" / "ALL FUNCTIONS (M) #a..#b"
          with FLAT numbering across both groups (so #N is consistent)
      B3: _show_ranking shows "(unranked)" for score 0
      B4: FunctionPickerScreen modal for multi-match searches
      B5: _resolve_function_query accepts #N / 0xADDR / name-substring
      B6: _sync_tree_cursor moves tree cursor after jump
      B7: action_goto_address uses resolver + picker
      B8: HelpScreen mentions new G syntax
      B9: HexScreen and _format_hex skip IL_ pseudo-addresses (managed)
  - Onda 18 (workspaces + expand + worktime + scroll sync + hex focus):
      C1: F expand (150 / 1000 with focus / unlimited) — _expanded_mode
      C2: Ctrl+T → WorkTimeReportScreen modal (WorkTimeStore.format_report)
      C3: Ctrl+W → new workspace (prompt path, run analysis, save)
      C4: Ctrl+] / Ctrl+[ → next/prev workspace
      C5: Alt+X → close active workspace (quit if last)
      C6: Ctrl+L → reload analyzer (for cold workspaces)
      C7: RAM-aware hot/cold workspace storage (hot = analyzer alive;
          cold = JSON reload + lazy analyzer)
      C8: Per-workspace UI state (panes, layout, filter, expanded,
          selected, history, cols, stack ratio)
      C9: Persistence in ~/.rpda/workspaces.json (restored when the
          active binary matches the passed --tui path)
      C10: Scroll sync detail→asm+hex (pauses when asm/hex has focus)
      C11: FocusableStatic gains arrow/PgUp/PgDn/Home/End scroll bindings
      C12: Per-workspace TUI time recording (hot: analyzer.record_tui_time;
           cold: WorkTimeStore.record_session directly)
      C13: Caches _fn_by_addr and _capabilities_cache (invalidate on switch)
      C14: Fix i binding conflict (find_import wins, import alias dropped)
      This is a history comment section kept in the code for anyone
      who wants to see what changed with the last commits.
"""
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from .constants import CAPABILITY_FAMILIES
try:
    from textual.app import App, ComposeResult
    from textual.containers import Container, Horizontal, Vertical, VerticalScroll
    from textual.widgets import Footer, Input, Markdown, Static, Tree
    from textual.binding import Binding
    from textual.screen import ModalScreen
    from rich.markup import escape
    _TEXTUAL_OK = True
except ImportError:
    _TEXTUAL_OK = False
    escape = lambda s: s
from .annotations import AnnotationStore, apply_var_renames
def is_available() -> bool:
    return _TEXTUAL_OK
# ----------------------------------------------------------------------
# RAM detection (workspaces hot/cold decision)
# ----------------------------------------------------------------------
def _detect_free_ram_gb() -> float:
    """Return available RAM in GiB. Prefers psutil, falls back to /proc."""
    try:
        import psutil
        return psutil.virtual_memory().available / (1024 ** 3)
    except ImportError:
        pass
    try:
        with open('/proc/meminfo', 'r') as f:
            for line in f:
                if line.startswith('MemAvailable:'):
                    kb = int(line.split()[1])
                    return kb / (1024 ** 2)
    except Exception:
        pass
    return 0.0
def _workspaces_json_path() -> Path:
    return Path.home() / '.rpda' / 'workspaces.json'
def _load_workspaces_file() -> Dict:
    try:
        p = _workspaces_json_path()
        if p.exists():
            data = json.loads(p.read_text(encoding='utf-8'))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}
def _save_workspaces_file(data: Dict) -> None:
    try:
        p = _workspaces_json_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.json.tmp')
        tmp.write_text(
            json.dumps(data, indent=2, ensure_ascii=False),
            encoding='utf-8',
        )
        os.replace(tmp, p)
    except Exception:
        pass
# ----------------------------------------------------------------------
# Session prep
# ----------------------------------------------------------------------
def _prepare_session(analysis_results: Dict, analyzer=None) -> Dict:
    threat = analysis_results.get('threat_analysis') or {}
    chain = analysis_results.get('attack_chain') or {}
    profile = analysis_results.get('profile') or {}
    re_ctx = analysis_results.get('re_context') or {}
    framework_summary = analysis_results.get('framework_summary') or {}
    entry_chain = analysis_results.get('entry_chain') or []
    import_export = analysis_results.get('import_export') or {}
    mode = analysis_results.get('mode') or 'auto'
    raw_functions = analysis_results.get('functions') or []
    legacy_corrupt = bool(raw_functions
                          and isinstance(raw_functions[0], str))
    if legacy_corrupt:
        try:
            from .config import logger
            logger.warning(
                "Legacy corrupt JSON detected — functions were saved as "
                "strings (old storage.py bug). Re-run the analysis to "
                "regenerate: rpda --tui <binary>"
            )
        except Exception:
            pass
    strings = analysis_results.get('interesting_strings') or []
    functions = _normalize_functions(raw_functions)
    ranked: List[Dict] = []
    if analyzer is not None:
        try:
            from .ranking import compute_interest_scores
            ranked = compute_interest_scores(analysis_results, analyzer)
        except Exception:
            ranked = []
    if not ranked:
        ranked = _rank_from_json(analysis_results)
    # TUI: ensure EVERY function appears in the ranking. Functions not
    # scored by compute_interest_scores get score 0 and empty reasons,
    # but they are still visible and selectable in the tree.
    ranking_addrs = {r.get('address') for r in ranked if r.get('address')}
    for fn in functions:
        addr = fn.get('address')
        if addr and addr not in ranking_addrs:
            ranked.append({
                'function': fn.get('name', '?'),
                'address': addr,
                'score': 0.0,
                'reasons': [],
            })
            ranking_addrs.add(addr)
    call_graph = {}
    if analyzer is not None:
        call_graph = getattr(analyzer, '_call_graph', {}) or {}
    return {
        'binary_name': (analysis_results.get('binary_info') or {}).get('name', '?'),
        'binary_path': (analysis_results.get('binary_info') or {}).get('path', '?'),
        'sha256': ((re_ctx.get('hashes') or {}).get('sha256') or '?'),
        'verdict': threat.get('verdict', 'UNKNOWN'),
        'score': threat.get('score', 0.0),
        'evidence': threat.get('evidence_support', 0),
        'language': profile.get('language', '?'),
        'framework': profile.get('framework') or '-',
        'chain': chain,
        'mode': mode,
        'entry_chain': entry_chain,
        'framework_summary': framework_summary,
        'analysis_quality': analysis_results.get('analysis_quality') or {},
        'program_identity': re_ctx.get('program_identity') or {},
        'import_export': import_export,
        'ranking': ranked,
        'strings': strings,
        'functions': functions,
        'iocs': threat.get('iocs') or {},
        'mitre': threat.get('mitre_techniques') or [],
        'reasons': threat.get('reasons') or [],
        'call_graph': call_graph,
        'legacy_corrupt': legacy_corrupt,
    }
def _normalize_functions(functions: List) -> List[Dict]:
    out = []
    for fn in functions:
        if isinstance(fn, dict):
            out.append(fn)
            continue
        if isinstance(fn, str):
            continue
        out.append({
            'name': getattr(fn, 'name', '?'),
            'address': getattr(fn, 'address', '?'),
            'code_lines': getattr(fn, 'code_lines', []),
            'decompiler_used': getattr(fn, 'decompiler_used', '?'),
            'complexity': getattr(fn, 'complexity', 0),
            'reachable': getattr(fn, 'reachable', True),
            'basic_blocks': getattr(fn, 'basic_blocks', 0),
            'params': getattr(fn, 'params', []),
            'origin': getattr(fn, 'origin', 'unknown'),
            'origin_confidence': getattr(fn, 'origin_confidence', 0.0),
            'origin_evidence': getattr(fn, 'origin_evidence', []),
            'framework_name': getattr(fn, 'framework_name', None),
            'imports': getattr(fn, 'imports', []) or [],
            'external_calls': getattr(fn, 'external_calls', []) or [],
            'calls': getattr(fn, 'calls', []) or [],
        })
    return out
def _rank_from_json(analysis_results: Dict) -> List[Dict]:
    threat = analysis_results.get('threat_analysis') or {}
    artifacts: Dict[str, int] = {}
    for s in (threat.get('suspicious_strings') or []):
        if s.get('kind') != 'known_malware':
            continue
        for ref in (s.get('referenced_by') or []):
            artifacts[ref] = artifacts.get(ref, 0) + 1
    funcs = _normalize_functions(analysis_results.get('functions') or [])
    out = []
    for fn in funcs:
        name = fn.get('name', '?')
        addr = fn.get('address', '?')
        comp = fn.get('complexity', 0) or 0
        score = artifacts.get(name, 0) * 50 + min(comp * 0.5, 10)
        if score > 0:
            out.append({'function': name, 'address': addr,
                        'score': round(score, 1), 'reasons': []})
    if not out:
        for fn in funcs:
            if fn.get('code_lines'):
                out.append({
                    'function': fn.get('name', '?'),
                    'address': fn.get('address', '?'),
                    'score': len(fn.get('code_lines', [])),
                    'reasons': [f"{len(fn.get('code_lines', []))} lines"],
                })
    out.sort(key=lambda x: -x['score'])
    return out[:20]
# ======================================================================
# Workspace
# ======================================================================
@dataclass
class Workspace:
    binary_path: str
    binary_name: str
    sha: str
    analysis_results: Dict
    session: Dict
    analyzer: Optional[Any]
    hot: bool
    created_at: float
    # UI state — saved/restored on switch
    panes_visible: Dict[str, bool] = field(default_factory=dict)
    layout_mode: str = 'sidebar'
    hide_libraries: bool = False
    expanded_mode: bool = False
    selected: Dict = field(default_factory=dict)
    history: List[Dict] = field(default_factory=list)
    history_idx: int = -1
    main_cols: Dict[str, int] = field(default_factory=dict)
    stack_ratio_idx: int = 0
    active_since: Optional[float] = None
    tui_seconds_accumulated: float = 0.0
# ======================================================================
# Widgets & Modals
# ======================================================================
if _TEXTUAL_OK:
    class FocusableMarkdown(Markdown):
        """Markdown that can receive focus."""
        can_focus = True
    class FocusableStatic(Static):
        """Static that can receive focus and scroll via keyboard."""
        can_focus = True
        BINDINGS = [
            Binding('up', 'pane_scroll_up', 'Up', show=False),
            Binding('down', 'pane_scroll_down', 'Down', show=False),
            Binding('pageup', 'pane_scroll_page_up', 'Page Up', show=False),
            Binding('pagedown', 'pane_scroll_page_down', 'Page Down', show=False),
            Binding('home', 'pane_scroll_home', 'Home', show=False),
            Binding('end', 'pane_scroll_end', 'End', show=False),
        ]
        def action_pane_scroll_up(self):
            try:
                self.scroll_relative(y=-1, animate=False)
            except Exception:
                pass
        def action_pane_scroll_down(self):
            try:
                self.scroll_relative(y=1, animate=False)
            except Exception:
                pass
        def action_pane_scroll_page_up(self):
            try:
                h = max(1, (self.size.height or 10) - 2)
                self.scroll_relative(y=-h, animate=False)
            except Exception:
                pass
        def action_pane_scroll_page_down(self):
            try:
                h = max(1, (self.size.height or 10) - 2)
                self.scroll_relative(y=h, animate=False)
            except Exception:
                pass
        def action_pane_scroll_home(self):
            try:
                self.scroll_to(y=0, animate=False)
            except Exception:
                pass
        def action_pane_scroll_end(self):
            try:
                self.scroll_to(y=self.max_scroll_y, animate=False)
            except Exception:
                pass
    class FocusableScrollPane(VerticalScroll):
        """Focusable, scrollable pane for ASM/HEX content.
        Static widgets in Textual don't compute max_scroll_y reliably even
        with overflow:auto, so scroll actions were no-ops. Wrapping the
        content Static in a VerticalScroll gives us real scroll capability
        and reliable max_scroll_y for keyboard scroll + scroll sync.
        """
        can_focus = True
        BINDINGS = [
            Binding('up', 'pane_up', 'Up', show=False, priority=True),
            Binding('down', 'pane_down', 'Down', show=False, priority=True),
            Binding('pageup', 'pane_pgup', 'Page Up', show=False, priority=True),
            Binding('pagedown', 'pane_pgdn', 'Page Down', show=False, priority=True),
            Binding('home', 'pane_home', 'Home', show=False, priority=True),
            Binding('end', 'pane_end', 'End', show=False, priority=True),
        ]
        def action_pane_up(self):
            try:
                self.scroll_up(animate=False)
            except Exception:
                pass
        def action_pane_down(self):
            try:
                self.scroll_down(animate=False)
            except Exception:
                pass
        def action_pane_pgup(self):
            try:
                self.scroll_page_up(animate=False)
            except Exception:
                pass
        def action_pane_pgdn(self):
            try:
                self.scroll_page_down(animate=False)
            except Exception:
                pass
        def action_pane_home(self):
            try:
                self.scroll_home(animate=False)
            except Exception:
                pass
        def action_pane_end(self):
            try:
                self.scroll_end(animate=False)
            except Exception:
                pass
    # ------------------------------------------------------------------
    # Modals
    # ------------------------------------------------------------------
    class HelpScreen(ModalScreen):
        can_focus = True
        BINDINGS = [
            Binding('escape', 'close', 'Close'),
            Binding('q', 'close', 'Close'),
            Binding('f1', 'close', 'Close'),
        ]
        CSS = """
        HelpScreen {
            align: center middle;
            background: $surface;
        }
        #help-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 85%;
            height: 85%;
        }
        #help-title {
            background: $primary;
            color: $text;
            padding: 0 1;
            width: 100%;
        }
        """
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static("[b]rpda TUI — Keybindings[/b]", id="help-title"),
                VerticalScroll(
                    Markdown(
                        "**Panes**\n"
                        "- `1`/`T` chain | `2` detail | `3`/`v` ASM | `4`/`b` HEX | `5` IOC\n"
                        "- `X` close focused pane\n"
                        "- `[` / `]` prev/next pane | `Tab`/`Shift+Tab` cycle focus\n"
                        "- Arrows / PgUp / PgDn / Home / End scroll focused ASM/HEX\n\n"
                        "**Workspaces** (multiple binaries in one session)\n"
                        "- `Ctrl+W` new (options dialog, runs in background) | "
                        "`Ctrl+O` background jobs | `Ctrl+]`/`Alt+.` next\n"
                        "- `Alt+1..9` jump directly | `Alt+X` close | "
                        "`Ctrl+L` reload analyzer\n\n"
                        "**Layout**\n"
                        "- `w` cycle layout: sidebar → bottom-v → bottom-h → focus\n"
                        "- `-` / `=` resize focused pane (sidebar width or stack ratio)\n\n"
                        "**Navigation**\n"
                        "- `H` / `J` back/forward in history\n"
                        "- `G` go to: `0xADDR` | `#N` (rank) | name substring\n"
                        "- `f` hide/show CRT/framework/library functions\n"
                        "- `F` expand pseudocode (150 / 1000 / unlimited)\n"
                        "- `i` find and jump to an imported API\n"
                        "- `Enter` open selected\n\n"
                        "**Annotations** (saved to `~/.rpda/annotations.json`)\n"
                        "- `K` comment | `L` line | `N` rename fn | `V` rename var | `t` tag\n\n"
                        "**Actions**\n"
                        "- `y` yank pseudocode | `x` xrefs\n"
                        "- `B` fullscreen HEX modal\n"
                        "- `D` open ASM/HEX in editor | `I` reimport\n"
                        "- `Z` scratch editor (empty file)\n"
                        "- `Ctrl+T` work time report\n"
                        "- `g` copy `goto` | `c` copy details | `d` diff | `/` search\n\n"
                        "**Export**\n"
                        "- `S` txt | `Ctrl+X` c | `R` r2 | `E` ghidra\n\n"
                        "**Close**: `Esc` / `q` / `F1` (modal) — **Quit app**: `Ctrl+Q`\n"
                    ),
                    id="help-scroll",
                ),
                Static("Press Esc / q / F1 to close", classes="dim-hint"),
                id="help-box",
            )
        def on_mount(self):
            self.focus()
        def action_close(self):
            self.dismiss()
    # ------------------------------------------------------------------
    class PromptScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'cancel', 'Cancel')]
        CSS = """
        PromptScreen {
            align: center middle;
            background: $surface;
        }
        #prompt-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 70%;
            height: auto;
        }
        #prompt-title {
            background: $primary;
            color: $text;
            padding: 0 1;
            width: 100%;
        }
        """
        def __init__(self, title: str, placeholder: str = "",
                     current: str = ""):
            super().__init__()
            self._title = title
            self._placeholder = placeholder
            self._current = current
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static(f"[b]{escape(self._title)}[/b]", id="prompt-title"),
                Input(value=self._current, placeholder=self._placeholder,
                      id="prompt-input"),
                Static("Enter to save, Esc to cancel", classes="dim-hint"),
                id="prompt-box",
            )
        def on_mount(self):
            self.query_one("#prompt-input", Input).focus()
        def action_cancel(self):
            self.dismiss(None)
        def on_input_submitted(self, event: Input.Submitted):
            self.dismiss(event.value)
    class NewWorkspaceScreen(ModalScreen):
        """Pick a binary + options for a background analysis."""
        can_focus = True
        BINDINGS = [Binding('escape', 'cancel', 'Cancel'),
                    Binding('ctrl+s', 'start', 'Start')]
        CSS = """
        NewWorkspaceScreen { align: center middle; background: $surface; }
        #nw-box { background: $surface; border: thick $primary; padding: 1 2;
                  width: 86%; height: 90%; }
        #nw-title { background: $primary; color: $text; padding: 0 1; width: 100%; }
        .nw-label { margin-top: 1; color: $text-muted; }
        """
        def __init__(self, defaults: Optional[Dict] = None):
            super().__init__()
            self._defaults = defaults or {}
        def compose(self) -> ComposeResult:
            from textual.widgets import Button, Checkbox, Select
            from .jobs import BACKENDS, FLAG_SPECS, LIMITS, MODES
            d = self._defaults
            with VerticalScroll(id="nw-box"):
                yield Static("[b]New workspace — background analysis[/b]",
                             id="nw-title")
                yield Static("Binary path", classes="nw-label")
                yield Input(placeholder="/path/to/binary", id="nw-path")
                yield Static("Options (the analysis runs in a separate "
                             "process; the UI stays responsive)",
                             classes="nw-label")
                for spec in FLAG_SPECS:
                    yield Checkbox(spec['label'], False,
                                   id=f"nw-{spec['key']}")
                yield Static("Mode", classes="nw-label")
                yield Select([(m, m) for m in MODES],
                             value=d.get('mode', 'auto'),
                             allow_blank=False, id="nw-mode")
                yield Static("Limits profile", classes="nw-label")
                yield Select([(m, m) for m in LIMITS], value='default',
                             allow_blank=False, id="nw-limits")
                yield Static("Max functions (0 = use profile)",
                             classes="nw-label")
                yield Input(value="0", id="nw-maxfn")
                yield Static("Dynamic backend (used only if dynamic is "
                             "checked)", classes="nw-label")
                yield Select([(m, m) for m in BACKENDS], value='auto',
                             allow_blank=False, id="nw-backend")
                yield Static("Dynamic: extra argv for the target "
                             "(@@ = input file)", classes="nw-label")
                yield Input(placeholder="-f @@", id="nw-dargs")
                yield Static("Dynamic: seed input files "
                             "(space separated)", classes="nw-label")
                yield Input(placeholder="seed1.bin seed2.bin", id="nw-dinputs")
                yield Static("Extra rpda arguments (typed, as on the command "
                             "line)", classes="nw-label")
                yield Input(placeholder="--rules ./rules --decrypt-max 40",
                            id="nw-extra")
                yield Static("Ctrl+S or the button starts; Esc cancels. "
                             "Dynamic verification runs the sample under "
                             "Valgrind/emulation with the safety gates of "
                             "the CLI.", classes="dim-hint")
                yield Button("Start analysis", id="nw-start", variant="primary")
                yield Button("Cancel", id="nw-cancel")
        def on_mount(self):
            self.query_one("#nw-path", Input).focus()
        def action_cancel(self):
            self.dismiss(None)
        def on_button_pressed(self, event):
            if event.button.id == "nw-start":
                self.action_start()
            else:
                self.dismiss(None)
        def action_start(self):
            from textual.widgets import Checkbox, Select
            from .jobs import FLAG_SPECS
            path = self.query_one("#nw-path", Input).value.strip()
            selected = [sp['key'] for sp in FLAG_SPECS
                        if self.query_one(f"#nw-{sp['key']}", Checkbox).value]
            self.dismiss({
                'path': path,
                'selected': selected,
                'choices': {
                    'mode': self.query_one("#nw-mode", Select).value,
                    'limits': self.query_one("#nw-limits", Select).value,
                    'max_functions':
                        self.query_one("#nw-maxfn", Input).value,
                    'dynamic_backend':
                        self.query_one("#nw-backend", Select).value,
                    'dynamic_args':
                        self.query_one("#nw-dargs", Input).value,
                    'dynamic_inputs':
                        self.query_one("#nw-dinputs", Input).value,
                },
                'extra': self.query_one("#nw-extra", Input).value,
            })
    class JobsScreen(ModalScreen):
        """Background analyses: status, log tail, cancel."""
        can_focus = True
        BINDINGS = [Binding('escape', 'close', 'Close'),
                    Binding('q', 'close', 'Close'),
                    Binding('c', 'cancel_job', 'Cancel job'),
                    Binding('[', 'prev_job', 'Prev'),
                    Binding(']', 'next_job', 'Next')]
        CSS = """
        JobsScreen { align: center middle; background: $surface; }
        #jobs-box { background: $surface; border: thick $primary; padding: 1 2;
                    width: 90%; height: 85%; }
        """
        def __init__(self, manager):
            super().__init__()
            self._mgr = manager
            self._idx = max(len(manager.jobs) - 1, 0)
        def compose(self) -> ComposeResult:
            yield VerticalScroll(Static("", id="jobs-text"), id="jobs-box")
        def on_mount(self):
            self._draw()
            self.set_interval(1.0, self._draw)
        def _draw(self):
            jobs = self._mgr.jobs
            if not jobs:
                txt = "[b]Background analyses[/b]\n\nNo jobs yet. Ctrl+W starts one."
            else:
                self._idx = min(self._idx, len(jobs) - 1)
                lines = ["[b]Background analyses[/b]  ([ ] switch, c cancel, "
                         "Esc = keep working; the new workspace opens "
                         "automatically when the analysis finishes)", ""]
                for i, j in enumerate(jobs):
                    mark = ">" if i == self._idx else " "
                    lines.append(
                        f"{mark} {i + 1}. {escape(j.name)}  "
                        f"[b]{j.status()}[/b]  {j.elapsed():.0f}s  "
                        f"{escape(' '.join(j.options)) or '(default options)'}")
                j = jobs[self._idx]
                lines += ["", f"Log: {escape(j.log_path)}"]
                if j.result_note:
                    lines.append(f"[b]Result:[/b] {escape(j.result_note)}")
                for w in j.warnings:
                    lines.append(f"[yellow]{escape(w)}[/yellow]")
                lines.append("")
                lines += [escape(x) for x in j.tail(18)]
                txt = "\n".join(lines)
            try:
                self.query_one("#jobs-text", Static).update(txt)
            except Exception:
                pass
        def action_close(self):
            self.dismiss(None)
        def action_cancel_job(self):
            if self._mgr.jobs:
                self._mgr.jobs[self._idx].cancel()
            self._draw()
        def action_prev_job(self):
            self._idx = max(0, self._idx - 1)
            self._draw()
        def action_next_job(self):
            self._idx = min(len(self._mgr.jobs) - 1, self._idx + 1)
            self._draw()
    # ------------------------------------------------------------------
    class WorkTimeReportScreen(ModalScreen):
        can_focus = True
        BINDINGS = [
            Binding('escape', 'close', 'Close'),
            Binding('q', 'close', 'Close'),
        ]
        CSS = """
        WorkTimeReportScreen {
            align: center middle;
            background: $surface;
        }
        #wt-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 70%;
            height: auto;
        }
        #wt-title {
            background: $primary;
            color: $text;
            padding: 0 1;
        }
        """
        def compose(self) -> ComposeResult:
            try:
                from .worktime import WorkTimeStore
                report = WorkTimeStore().format_report()
            except Exception as e:
                report = f"Work time unavailable: {e}"
            yield Vertical(
                Static("[b]Work Time[/b]", id="wt-title"),
                Static(report, markup=False),
                Static("Esc / q to close", classes="dim-hint"),
                id="wt-box",
            )
        def on_mount(self):
            self.focus()
        def action_close(self):
            self.dismiss(None)
    # ------------------------------------------------------------------
    class SearchScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'close', 'Close')]
        CSS = """
        SearchScreen {
            align: center middle;
            background: $surface;
        }
        #search-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 85%;
            height: 70%;
        }
        #search-title {
            background: $primary;
            color: $text;
            padding: 0 1;
            width: 100%;
        }
        #search-results {
            height: 1fr;
            border: round $primary;
            padding: 0 1;
        }
        """
        def __init__(self, session: Dict):
            super().__init__()
            self.session = session
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static("[b]Search[/b] (strings, functions, IOCs)",
                       id="search-title"),
                Input(placeholder="type query, Enter to search...",
                      id="search-input"),
                VerticalScroll(
                    Static("", id="search-results-content", markup=False),
                    id="search-results",
                ),
                id="search-box",
            )
        def on_mount(self):
            self.query_one("#search-input", Input).focus()
        def action_close(self):
            self.dismiss()
        def on_input_submitted(self, event: Input.Submitted):
            q = (event.value or '').strip().lower()
            if not q:
                return
            results = []
            for s in self.session['strings']:
                if q in (s.get('string', '') or '').lower():
                    results.append(
                        f"[{s.get('kind', '?'):12s}] "
                        f"{s.get('vaddr', '?'):>10s}  "
                        f"{s.get('string', '')[:80]}")
            for fn in self.session['functions']:
                if q in (fn.get('name', '') or '').lower():
                    results.append(
                        f"[function  ] "
                        f"{fn.get('address', '?'):>10s}  "
                        f"{fn.get('name', '')[:80]}")
            for kind, items in self.session['iocs'].items():
                if not isinstance(items, list):
                    continue
                for it in items:
                    v = it.get('value', '') if isinstance(it, dict) else str(it)
                    if q in v.lower():
                        results.append(f"[{kind:10s}] {v[:100]}")
            body = "\n".join(results[:200]) or "No matches"
            self.query_one("#search-results-content", Static).update(body)
    # ------------------------------------------------------------------
    class ImportPickerScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'close', 'Close')]
        CSS = """
        ImportPickerScreen {
            align: center middle;
            background: $surface;
        }
        #import-picker-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 85%;
            height: 75%;
        }
        #import-picker-title {
            background: $primary;
            color: $text;
            padding: 0 1;
        }
        #import-picker-tree {
            height: 1fr;
            border: round $primary;
        }
        """
        def __init__(self, imports: List[str],
                     called_by: Dict[str, List[Dict]],
                     display_name_fn):
            super().__init__()
            self._imports = imports
            self._called_by = called_by
            self._display_name_fn = display_name_fn
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static("[b]Find import[/b]", id="import-picker-title"),
                Tree("Imports", id="import-picker-tree"),
                Static("Enter: select functions  |  Esc: close",
                       classes="dim-hint"),
                id="import-picker-box",
            )
        def on_mount(self):
            tree = self.query_one("#import-picker-tree", Tree)
            tree.show_root = False
            for api in self._imports:
                called = self._called_by.get(api.lower()) or []
                node = tree.root.add(
                    f"{escape(api)} ({len(called)})",
                    data={'type': 'import_api', 'api': api},
                    expand=False)
                for item in called:
                    name = self._display_name_fn(
                        item.get('addr', ''), item.get('name', '?'))
                    node.add_leaf(
                        escape(name),
                        data={'type': 'import_call',
                              'address': item.get('addr', ''),
                              'function': name,
                              'api': api})
            tree.focus()
        def action_close(self):
            self.dismiss(None)
        def on_tree_node_selected(self, event: Tree.NodeSelected):
            data = event.node.data
            if isinstance(data, dict) and data.get('type') == 'import_call':
                self.dismiss({
                    'address': data.get('address'),
                    'function': data.get('function'),
                })
    # ------------------------------------------------------------------
    class HexScreen(ModalScreen):
        can_focus = True
        BINDINGS = [
            Binding('escape', 'close', 'Close'),
            Binding('q', 'close', 'Close'),
        ]
        CSS = """
        HexScreen {
            align: center middle;
            background: $surface;
        }
        #hex-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 90%;
            height: 75%;
        }
        #hex-title {
            background: $primary;
            color: $text;
            padding: 0 1;
            width: 100%;
        }
        #hex-scroll {
            height: 1fr;
        }
        #hex-content {
            height: 1fr;
            padding: 0 1;
        }
        """
        def __init__(self, analyzer, addr: str, size: int = 512):
            super().__init__()
            self._hex_analyzer = analyzer
            self._hex_addr = addr
            self._hex_size = size
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static(
                    f"[b]HEX — {escape(self._hex_addr)}[/b]  "
                    f"({self._hex_size} bytes)",
                    id="hex-title",
                ),
                VerticalScroll(
                    Static("", id="hex-content", markup=False),
                    id="hex-scroll",
                ),
                Static("Esc / q to close", classes="dim-hint"),
                id="hex-box",
            )
        def on_mount(self):
            self.focus()
            target = self.query_one("#hex-content", Static)
            if self._hex_analyzer is None:
                target.update(
                    "Hex view requires a live analyzer.\n"
                    "Press Ctrl+L in the main TUI to reload, or re-run: "
                    "rpda --tui <binary>"
                )
                return
            addr_raw = self._hex_addr
            if isinstance(addr_raw, str) and addr_raw.startswith("IL_"):
                target.update(
                    "(managed method — IL_ pseudo-address, no native hex)")
                return
            try:
                if isinstance(addr_raw, str):
                    s = addr_raw.strip()
                    if s.lower().startswith('0x'):
                        addr_int = int(s, 16)
                    else:
                        addr_int = int(s, 16)
                else:
                    addr_int = int(addr_raw)
            except (ValueError, TypeError):
                target.update(f"Invalid address: {addr_raw}")
                return
            try:
                data = self._hex_analyzer._read_bytes_at(
                    addr_int, self._hex_size, cap=self._hex_size)
            except Exception as e:
                target.update(f"Read failed: {e}")
                return
            if not data:
                target.update(f"(no data at 0x{addr_int:x})")
                return
            lines = []
            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                hex_part = ' '.join(f'{b:02x}' for b in chunk)
                hex_padded = hex_part.ljust(48)
                ascii_part = ''.join(
                    chr(b) if 32 <= b < 127 else '.'
                    for b in chunk
                )
                lines.append(
                    f"{addr_int + i:08x}  {hex_padded} |{ascii_part}|")
            target.update('\n'.join(lines))
        def action_close(self):
            self.dismiss()
    # ------------------------------------------------------------------
    class FunctionPickerScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'cancel', 'Cancel')]
        CSS = """
        FunctionPickerScreen {
            align: center middle;
            background: $surface;
        }
        #picker-box {
            background: $surface;
            border: thick $primary;
            padding: 1 2;
            width: 85%;
            height: 70%;
        }
        #picker-title {
            background: $primary;
            color: $text;
            padding: 0 1;
            width: 100%;
        }
        #picker-tree {
            height: 1fr;
        }
        """
        def __init__(self, matches, display_name_fn, tag_prefix_fn):
            super().__init__()
            self._matches = matches
            self._display_name_fn = display_name_fn
            self._tag_prefix_fn = tag_prefix_fn
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static(
                    f"[b]{len(self._matches)} match(es) — "
                    f"Enter to jump, Esc to cancel[/b]",
                    id="picker-title",
                ),
                Tree("Functions", id="picker-tree"),
                Static("Esc to cancel", classes="dim-hint"),
                id="picker-box",
            )
        def on_mount(self):
            try:
                tree = self.query_one("#picker-tree", Tree)
                tree.show_root = False
                tree.root.expand()
                for item in self._matches[:200]:
                    addr = item.get('address', '') or ''
                    orig = item.get('function', '') or '?'
                    try:
                        display = self._display_name_fn(addr, orig)
                    except Exception:
                        display = orig
                    try:
                        tag = self._tag_prefix_fn(addr)
                    except Exception:
                        tag = ''
                    score = item.get('score', 0) or 0
                    label = (f"[{score:5.1f}] {tag}"
                             f"{escape(display)} @ {escape(addr)}")
                    node_data = dict(item)
                    node_data['type'] = 'ranking'
                    tree.root.add_leaf(label, data=node_data)
                tree.focus()
            except Exception:
                pass
        def on_tree_node_selected(self, event: Tree.NodeSelected):
            data = event.node.data
            if data:
                self.dismiss(data)
        def action_cancel(self):
            self.dismiss(None)
    # ==================================================================
    # Main App
    # ==================================================================
    class RpdaApp(App):
        CSS = """
        Screen {
            background: $surface;
            layout: vertical;
        }
        #top-bar {
            height: 1;
            width: 100%;
            background: $panel;
            padding: 0 1;
            margin: 0;
        }
        #main-grid {
            height: 1fr;
            layout: grid;
            grid-size: 4 1;
            grid-columns: 30 1fr 0 40;
        }
        #chain-pane, #center-pane, #sidebar-pane, #ioc-pane {
            border: round $primary;
            height: 1fr;
            padding: 0 1;
            min-width: 1;
        }
        #main-grid > #chain-pane,
        #main-grid > #center-pane,
        #main-grid > #sidebar-pane,
        #main-grid > #ioc-pane {
            overflow: hidden;
        }
        #main-grid.layout-focus > #chain-pane,
        #main-grid.layout-focus > #ioc-pane,
        #main-grid.layout-focus > #sidebar-pane {
            visibility: hidden;
        }
        #chain-pane:focus-within,
        #center-pane:focus-within,
        #sidebar-pane:focus-within,
        #ioc-pane:focus-within {
            border: round $accent;
        }
        .pane-title {
            background: $primary;
            color: $text;
            text-style: bold;
            padding: 0 1;
        }
        #center-pane {
            layout: vertical;
        }
        #detail-pane {
            height: 1fr;
        }
        #stack-area {
            display: none;
            height: 0;
            layout: vertical;
        }
        #main-grid.layout-bottom-v #center-pane.stack-on #detail-pane {
            height: 3fr;
        }
        #main-grid.layout-bottom-v #center-pane.stack-on #stack-area {
            height: 2fr;
            display: block;
            layout: vertical;
        }
        #main-grid.layout-bottom-h #center-pane.stack-on #detail-pane {
            height: 3fr;
        }
        #main-grid.layout-bottom-h #center-pane.stack-on #stack-area {
            height: 2fr;
            display: block;
            layout: horizontal;
        }
        #stack-asm-scroll, #stack-hex-scroll,
        #sidebar-asm-scroll, #sidebar-hex-scroll {
            height: 1fr;
            border: round $primary;
            padding: 0 1;
        }
        #stack-asm-scroll:focus, #stack-hex-scroll:focus,
        #sidebar-asm-scroll:focus, #sidebar-hex-scroll:focus {
            border: round $accent;
        }
        #stack-asm-panel, #stack-hex-panel,
        #sidebar-asm-panel, #sidebar-hex-panel {
            height: auto;
        }
        #stack-asm-scroll, #sidebar-asm-scroll {
            display: none;
        }
        #stack-hex-scroll, #sidebar-hex-scroll {
            display: none;
        }
        .dim-hint {
            color: $text-muted;
            padding: 1 0;
        }
        Tree {
            background: $surface;
        }
        Footer {
            background: $panel;
        }
        """
        BINDINGS = [
            Binding('q', 'quit', 'Quit'),
            Binding('ctrl+q', 'quit_force', 'Quit', priority=True),
            Binding('?', 'help', 'Help'),
            Binding('f1', 'help', 'Help'),
            Binding('/', 'search', 'Search'),
            Binding('g', 'ghidra_goto', 'Ghidra'),
            Binding('c', 'copy_details', 'Copy'),
            Binding('d', 'diff', 'Diff'),
            Binding('[', 'pane_prev', '< Pane'),
            Binding(']', 'pane_next', 'Pane >'),
            Binding('w', 'cycle_layout', 'Layout'),
            # Pane toggles
            Binding('1', 'toggle_chain', 'Chain'),
            Binding('T', 'toggle_chain', 'Chain', show=False),
            Binding('2', 'toggle_detail', 'Detail'),
            Binding('3', 'toggle_asm', 'ASM'),
            Binding('v', 'toggle_asm', 'ASM', show=False),
            Binding('4', 'toggle_hex', 'HEX'),
            Binding('b', 'toggle_hex', 'HEX', show=False),
            Binding('5', 'toggle_ioc', 'IOC'),
            Binding('X', 'close_focused_pane', 'Close'),
            # Annotations
            Binding('K', 'add_comment', 'Comment'),
            Binding('L', 'add_line_comment', 'Line'),
            Binding('N', 'rename_function', 'Rename'),
            Binding('V', 'rename_var', 'Var'),
            Binding('t', 'cycle_tag', 'Tag'),
            # Navigation
            Binding('G', 'goto_address', 'GoTo'),
            Binding('f', 'toggle_library_filter', 'Lib filter'),
            Binding('F', 'toggle_expand', 'Expand'),
            Binding('i', 'find_import', 'Find import'),
            Binding('H', 'history_back', '< Back'),
            Binding('J', 'history_forward', 'Fwd >'),
            # Workspaces
            Binding('ctrl+o', 'jobs', 'Jobs', show=False, priority=True),
            Binding('ctrl+w', 'new_workspace', 'New WS',
                    priority=True, show=False),
            Binding('ctrl+]', 'next_workspace', 'Next WS',
                    priority=True, show=False),
            Binding('alt+.', 'next_workspace', 'Next WS', show=False,
                    priority=True),
            # Direct workspace jump
            Binding('alt+1', 'goto_ws_1', 'WS 1', show=False, priority=True),
            Binding('alt+2', 'goto_ws_2', 'WS 2', show=False, priority=True),
            Binding('alt+3', 'goto_ws_3', 'WS 3', show=False, priority=True),
            Binding('alt+4', 'goto_ws_4', 'WS 4', show=False, priority=True),
            Binding('alt+5', 'goto_ws_5', 'WS 5', show=False, priority=True),
            Binding('alt+6', 'goto_ws_6', 'WS 6', show=False, priority=True),
            Binding('alt+7', 'goto_ws_7', 'WS 7', show=False, priority=True),
            Binding('alt+8', 'goto_ws_8', 'WS 8', show=False, priority=True),
            Binding('alt+9', 'goto_ws_9', 'WS 9', show=False, priority=True),
            Binding('alt+x', 'close_workspace', 'Close WS',
                    priority=True, show=False),
            Binding('ctrl+l', 'reload_analyzer', 'Reload',
                    priority=True, show=False),
            Binding('ctrl+t', 'worktime_report', 'WorkTime',
                    priority=True, show=False),
            # Actions
            Binding('y', 'yank_pseudocode', 'Yank'),
            Binding('x', 'show_xrefs', 'Xrefs'),
            Binding('B', 'open_hex', 'HEX full'),
            Binding('D', 'open_sidebar_in_editor', 'Editor'),
            Binding('Z', 'open_scratch_editor', 'Scratch'),
            Binding('-', 'resize_shrink', 'Resize -'),
            Binding('=', 'resize_grow', 'Resize +'),
            # Export
            Binding('S', 'export_txt', 'Export txt'),
            Binding('ctrl+x', 'export_c', 'Export c', priority=True),
            Binding('R', 'export_r2', 'Export r2'),
            Binding('E', 'export_ghidra', 'Export Ghidra'),
            Binding('O', 'open_in_editor', 'Editor fn'),
            Binding('I', 'import_from_editor', 'Import'),
            Binding('o', 'open_in_editor', 'Editor fn', show=False),
        ]
        _PANE_ORDER = ['#chain-tree', '#detail-md',
                       '#sidebar-asm-scroll', '#sidebar-hex-scroll',
                       '#stack-asm-scroll', '#stack-hex-scroll',
                       '#ioc-md']
        _LAYOUTS = ['layout-3col', 'layout-2col',
                    'layout-focus-detail', 'layout-focus-chain']
        _TAG_CYCLE = [None, 'analyzed', 'safe', 'suspect', 'malicious']
        def __init__(self, session: Dict, raw_results: Dict, analyzer=None,
                     workspace_snapshot: Optional[Dict] = None):
            super().__init__()
            self.session = session
            self.raw = raw_results
            self.analyzer = analyzer
            self.selected: Dict = {}
            self._history: List[Dict] = []
            self._history_idx: int = -1
            self._annotations = AnnotationStore()
            self._sha = session.get('sha256', '?')
            self._layout_idx = 0
            # Editor integration
            self._cli_editor: Optional[str] = None
            self._rpda_config: Dict = {}
            try:
                from .config import _load_rpda_config
                self._rpda_config = _load_rpda_config()
            except Exception:
                self._rpda_config = {}
            self._editor_last_path: Optional[Path] = None
            self._editor_single_addr: Optional[str] = None
            self._building_tree: bool = False
            # Pane visibility — all 5 independently toggleable
            self._panes_visible: Dict[str, bool] = {
                'chain': True,
                'detail': True,
                'asm': False,
                'hex': False,
                'ioc': True,
            }
            # Layout mode
            self._layout_mode: str = 'sidebar'
            self._main_cols = {'chain': 30, 'sidebar': 50, 'ioc': 40}
            self._stack_ratios = [(2, 2), (3, 2), (2, 3)]
            self._stack_ratio_idx = 0
            self._last_disasm_addr: Optional[str] = None
            self._scroll_sync_on: bool = True
            self._editor_asm_last_path: Optional[Path] = None
            self._editor_asm_addr: Optional[str] = None
            mode = session.get('mode') or 'auto'
            self._hide_libraries = mode in ('explore', 'analytic', 'auto')
            # Onda 18 — workspaces + expand
            self._workspaces: List[Workspace] = []
            self._active_ws_idx: int = 0
            self._workspace_snapshot: Optional[Dict] = workspace_snapshot
            self._expanded_mode: bool = False
            self._analysis_config: Dict = {}
            self._fn_by_addr: Optional[Dict[str, Dict]] = None
            self._capabilities_cache: Optional[List] = None
            self._top_bar_base: str = ''
        # ----------------------------------------------------------
        # Global binding check — T9 + T10
        # ----------------------------------------------------------
        def check_action(self, action: str, parameters: tuple):
            modal_active = len(self.screen_stack) > 1
            if modal_active:
                if action in (
                        'quit', 'help', 'cycle_layout',
                        'pane_prev', 'pane_next',
                        'ghidra_goto', 'copy_details', 'diff',
                        'add_comment', 'add_line_comment',
                        'rename_function', 'rename_var', 'cycle_tag',
                        'goto_address', 'history_back', 'history_forward',
                        'yank_pseudocode', 'show_xrefs',
                        'export_txt', 'export_c', 'export_r2',
                        'export_ghidra', 'open_in_editor',
                        'import_from_editor', 'search',
                        'toggle_disasm', 'open_hex',
                        'toggle_asm_sidebar', 'toggle_hex_sidebar',
                        'open_sidebar_in_editor',
                        'resize_shrink', 'resize_grow',
                        'toggle_chain', 'toggle_detail',
                        'toggle_asm', 'toggle_hex', 'toggle_ioc',
                        'close_focused_pane', 'open_scratch_editor',
                        'toggle_library_filter', 'toggle_expand',
                        'find_import',
                        # Workspaces: modal takes over these
                        'new_workspace', 'next_workspace',
                        'prev_workspace', 'close_workspace',
                        'reload_analyzer', 'worktime_report',
                        'goto_ws_1', 'goto_ws_2', 'goto_ws_3',
                        'goto_ws_4', 'goto_ws_5', 'goto_ws_6',
                        'goto_ws_7', 'goto_ws_8', 'goto_ws_9',
                ):
                    return False
            return True
        # ----------------------------------------------------------
        # Compose
        # ----------------------------------------------------------
        def compose(self) -> ComposeResult:
            self._top_bar_base = self._build_top_bar_base()
            yield Static(self._top_bar_base, id="top-bar")
            with Container(id="main-grid"):
                with Vertical(id="chain-pane"):
                    yield Static("[b]CHAIN / RANK[/b]", classes="pane-title")
                    yield Tree("Root", id="chain-tree")
                with Vertical(id="center-pane"):
                    with VerticalScroll(id="detail-pane"):
                        yield Static("[b]DETAIL[/b]", classes="pane-title")
                        yield FocusableMarkdown("", id="detail-md")
                    with Vertical(id="stack-area"):
                        with FocusableScrollPane(id="stack-asm-scroll"):
                            yield Static("", id="stack-asm-panel",
                                         markup=False)
                        with FocusableScrollPane(id="stack-hex-scroll"):
                            yield Static("", id="stack-hex-panel",
                                         markup=False)
                with Vertical(id="sidebar-pane"):
                    yield Static("[b]SIDEBAR[/b]", classes="pane-title")
                    with FocusableScrollPane(id="sidebar-asm-scroll"):
                        yield Static("", id="sidebar-asm-panel",
                                     markup=False)
                    with FocusableScrollPane(id="sidebar-hex-scroll"):
                        yield Static("", id="sidebar-hex-panel",
                                     markup=False)
                with VerticalScroll(id="ioc-pane"):
                    yield Static("[b]IOCs / MITRE[/b]", classes="pane-title")
                    yield FocusableMarkdown("", id="ioc-md")
            yield Footer()
        def _build_top_bar_base(self) -> str:
            s = self.session
            if 'MALWARE' in s['verdict'] or 'INFECTED' in s['verdict']:
                color = 'red'
            elif 'SUSPICIOUS' in s['verdict'] or 'PACKED' in s['verdict']:
                color = 'yellow'
            else:
                color = 'green'
            ws_indicator = ''
            if len(self._workspaces) > 1:
                ws_indicator = (f"[{self._active_ws_idx + 1}/"
                                f"{len(self._workspaces)}] ")
            expanded = ' [EXPANDED]' if self._expanded_mode else ''
            return (
                f"{ws_indicator}"
                f"[b]{escape(s['binary_name'])}[/b]  |  "
                f"[{color}]{escape(s['verdict'])}[/] "
                f"(score {s['score']:.1f}, evidence={s['evidence']})  |  "
                f"lang={escape(s['language'])} "
                f"fw={escape(s['framework'])}{expanded}  |  "
                f"sha256={s['sha256'][:16]}..."
            )
        def on_mount(self):
            self._main_screen = self.screen
            self._tui_start = time.time()
            # Register the current binary as workspace 0
            self._register_initial_workspace()
            self._restore_saved_workspaces()
            # Configure analysis defaults for Ctrl+W new workspaces
            self._analysis_config = {
                'output_dir': str(getattr(
                    self.analyzer, 'output_dir', './analysis_output'))
                if self.analyzer is not None else './analysis_output',
                'limits': getattr(
                    self.analyzer, 'limit_profile', 'default')
                if self.analyzer is not None else 'default',
                'max_functions': getattr(
                    self.analyzer, 'max_functions', 1000)
                if self.analyzer is not None else 1000,
            }
            tree = self.query_one("#chain-tree", Tree)
            self._build_tree(tree)
            self._update_ioc_pane()
            self._update_detail_default()
            tree.focus()
            self._rebuild_layout()
            self._refresh_top_bar()
            try:
                det = self.query_one("#detail-pane", VerticalScroll)
                det.watch(det, "scroll_y", self._on_pt_scroll)
            except Exception:
                pass
            self.set_interval(1.0, self._update_top_bar_clock)
        # ----------------------------------------------------------
        # Onda 18 — Workspaces
        # ----------------------------------------------------------
        def _register_initial_workspace(self):
            """Create workspace 0 from the session/analyzer passed in."""
            hot = self.analyzer is not None
            ws = Workspace(
                binary_path=self.session.get('binary_path', '?'),
                binary_name=self.session.get('binary_name', '?'),
                sha=self.session.get('sha256', '?'),
                analysis_results=self.raw,
                session=self.session,
                analyzer=self.analyzer,
                hot=hot,
                created_at=time.time(),
                panes_visible=dict(self._panes_visible),
                layout_mode=self._layout_mode,
                hide_libraries=self._hide_libraries,
                expanded_mode=self._expanded_mode,
                selected=dict(self.selected),
                history=list(self._history),
                history_idx=self._history_idx,
                main_cols=dict(self._main_cols),
                stack_ratio_idx=self._stack_ratio_idx,
                active_since=time.time(),
            )
            self._workspaces.append(ws)
            self._active_ws_idx = 0
        def _restore_saved_workspaces(self):
            """Restore additional workspaces from snapshot as cold entries."""
            snapshot = self._workspace_snapshot
            if not snapshot:
                return
            saved = snapshot.get('saved_workspaces') or []
            current_sha = self.session.get('sha256', '')
            for w in saved:
                if not isinstance(w, dict):
                    continue
                if w.get('sha') == current_sha:
                    continue
                path = w.get('path', '')
                sha = w.get('sha', '')
                if not path or not sha:
                    continue
                try:
                    from .storage import ReportStore
                    results = ReportStore().load(sha)
                    if not results:
                        continue
                    session = _prepare_session(results, analyzer=None)
                    session['mode'] = w.get('mode', 'auto')
                    ws = Workspace(
                        binary_path=path,
                        binary_name=session.get('binary_name', '?'),
                        sha=sha,
                        analysis_results=results,
                        session=session,
                        analyzer=None,
                        hot=False,
                        created_at=time.time(),
                        panes_visible=dict(self._panes_visible),
                        layout_mode=self._layout_mode,
                        hide_libraries=self._hide_libraries,
                        expanded_mode=False,
                        selected={},
                        history=[],
                        history_idx=-1,
                        main_cols=dict(self._main_cols),
                        stack_ratio_idx=self._stack_ratio_idx,
                        active_since=None,
                    )
                    self._workspaces.append(ws)
                except Exception:
                    pass
        def _save_workspace_state(self, ws: Workspace):
            """Snapshot current UI state into ws (used before switching away)."""
            ws.panes_visible = dict(self._panes_visible)
            ws.layout_mode = self._layout_mode
            ws.hide_libraries = self._hide_libraries
            ws.expanded_mode = self._expanded_mode
            ws.selected = dict(self.selected)
            ws.history = list(self._history)
            ws.history_idx = self._history_idx
            ws.main_cols = dict(self._main_cols)
            ws.stack_ratio_idx = self._stack_ratio_idx
            ws.session = self.session
            ws.analysis_results = self.raw
            ws.analyzer = self.analyzer
            ws.hot = self.analyzer is not None
        def _restore_workspace_state(self, ws: Workspace):
            """Apply ws state to self.* (used after switching to ws)."""
            self.session = ws.session
            self.raw = ws.analysis_results
            self.analyzer = ws.analyzer
            self._sha = ws.sha
            self._panes_visible = dict(ws.panes_visible)
            self._layout_mode = ws.layout_mode
            self._hide_libraries = ws.hide_libraries
            self._expanded_mode = ws.expanded_mode
            self.selected = dict(ws.selected)
            self._history = list(ws.history)
            self._history_idx = ws.history_idx
            self._main_cols = dict(ws.main_cols)
            self._stack_ratio_idx = ws.stack_ratio_idx
            # Invalidate caches
            self._fn_by_addr = None
            self._capabilities_cache = None
        def _record_time_for_active_workspace(self):
            """Add elapsed time to active workspace's accumulator."""
            if not self._workspaces:
                return
            ws = self._workspaces[self._active_ws_idx]
            if ws.active_since is None:
                return
            elapsed = time.time() - ws.active_since
            ws.active_since = None
            if elapsed < 1.0:
                return
            ws.tui_seconds_accumulated += elapsed
            if ws.analyzer is not None:
                try:
                    ws.analyzer.record_tui_time(elapsed)
                except Exception:
                    pass
            else:
                try:
                    from .worktime import WorkTimeStore
                    now = time.time()
                    WorkTimeStore().record_session(
                        now - elapsed, now,
                        kind='tui',
                        mode=ws.session.get('mode', 'auto'),
                        sha256=ws.sha)
                except Exception:
                    pass
        def _persist_workspaces(self):
            data = {
                'active_idx': self._active_ws_idx,
                'workspaces': [
                    {
                        'path': ws.binary_path,
                        'sha': ws.sha,
                        'mode': ws.session.get('mode', 'auto'),
                    }
                    for ws in self._workspaces
                ],
            }
            _save_workspaces_file(data)
        def _switch_to_workspace(self, new_idx: int,
                                 save_current: bool = True,
                                 force: bool = False):
            if not self._workspaces:
                return
            n = len(self._workspaces)
            new_idx = max(0, min(n - 1, new_idx))
            if new_idx == self._active_ws_idx and not force:
                return
            # Save current (skipped when the active workspace was just
            # closed: its slot now belongs to a different workspace and
            # saving into it would overwrite that workspace's state).
            if save_current and 0 <= self._active_ws_idx < n:
                self._record_time_for_active_workspace()
                self._save_workspace_state(
                    self._workspaces[self._active_ws_idx])
            # Switch
            self._active_ws_idx = new_idx
            target = self._workspaces[new_idx]
            self._restore_workspace_state(target)
            target.active_since = time.time()
            # Rebuild UI
            tree = self.query_one("#chain-tree", Tree)
            self._build_tree(tree)
            self._update_ioc_pane()
            self._update_detail_default()
            self._rebuild_layout()
            self._refresh_top_bar()
            self._persist_workspaces()
            self.notify(
                f"Workspace {new_idx + 1}/{n}: {target.binary_name}")
        def _refresh_top_bar(self):
            self._top_bar_base = self._build_top_bar_base()
            self._update_top_bar_clock()
        def action_new_workspace(self):
            def on_close(spec):
                if not spec:
                    return
                self._start_background_analysis(spec)
            try:
                self.push_screen(
                    NewWorkspaceScreen(
                        {'mode': self.session.get('mode', 'auto')
                         if self.session.get('mode') in
                         ('auto', 'malware', 'explore', 'analytic')
                         else 'auto'}),
                    on_close,
                )
            except Exception as e:
                self._log_ui_error('new workspace dialog', e)
        def _log_ui_error(self, where: str, exc: BaseException):
            import traceback
            try:
                from .config import logger
                logger.error(f"TUI error in {where}: "
                             f"{traceback.format_exc()}")
            except Exception:
                pass
            self.notify(f"Error in {where}: {type(exc).__name__}: {exc} "
                        f"(details in reverse_analysis.log)")
        def action_jobs(self):
            mgr = getattr(self, '_job_mgr', None)
            if mgr is None:
                from .jobs import JobManager
                mgr = self._job_mgr = JobManager()
            self.push_screen(JobsScreen(mgr))
        def _start_background_analysis(self, spec: Dict):
            from .jobs import AnalysisJob, JobManager, build_command, \
                project_root
            path = (spec.get('path') or '').strip()
            if not path or not os.path.isfile(path):
                self.notify(f"File not found: {path or '(empty)'}")
                return
            try:
                self._start_background_analysis_inner(spec, path)
            except Exception as e:
                self._log_ui_error('starting background analysis', e)
        def _start_background_analysis_inner(self, spec: Dict, path: str):
            from .jobs import AnalysisJob, JobManager, build_command, \
                project_root
            cfg = dict(self._analysis_config)
            out_dir = cfg.get('output_dir') or './analysis_output'
            cmd, warns = build_command(
                path, spec.get('selected') or [], spec.get('choices') or {},
                spec.get('extra') or '', out_dir)
            if getattr(self, '_job_mgr', None) is None:
                self._job_mgr = JobManager()
            log = os.path.join(
                out_dir, 'jobs',
                f"{Path(path).name}-{time.strftime('%Y%m%d-%H%M%S')}.log")
            job = AnalysisJob(
                path=path, cmd=cmd, cwd=project_root(), log_path=log,
                mode=(spec.get('choices') or {}).get('mode') or 'auto',
                options=list(spec.get('selected') or []), warnings=warns)
            ok, why = self._job_mgr.add(job)
            if not ok:
                self.notify(why)
                return
            for w in warns:
                self.notify(w)
            self.notify(f"Analyzing {job.name} in background "
                        f"(Ctrl+O shows progress)")
            if not getattr(self, '_job_timer', None):
                self._job_timer = self.set_interval(1.0, self._poll_jobs)
            self._update_job_subtitle()
            try:
                self.push_screen(JobsScreen(self._job_mgr))
            except Exception as e:
                self._log_ui_error('opening jobs panel', e)
        def _update_job_subtitle(self):
            mgr = getattr(self, '_job_mgr', None)
            n = len(mgr.running()) if mgr else 0
            try:
                self.sub_title = f"{n} background analysis" + \
                    ("" if n == 1 else "es") if n else ""
            except Exception:
                pass
        def _poll_jobs(self):
            try:
                self._poll_jobs_inner()
            except Exception as e:
                self._log_ui_error('background job poll', e)
        def _poll_jobs_inner(self):
            from .config import logger
            mgr = getattr(self, '_job_mgr', None)
            if mgr is None:
                return
            for job in mgr.reap():
                st = job.status()
                logger.info(f"[bg-job] {job.name} finished: {st}")
                if st == 'cancelled':
                    job.result_note = "cancelled"
                    self.notify(f"Cancelled: {job.name}")
                    continue
                sha = job.sha256()
                results = None
                rpath = None
                try:
                    from .storage import ReportStore
                    store = ReportStore()
                    if sha:
                        rpath = store.reports_dir / f"{sha}.json"
                        fresh = (rpath.exists() and
                                 rpath.stat().st_mtime >= job.started - 2)
                        if st == 'done' or fresh:
                            results = store.load(sha)
                        logger.info(f"[bg-job] report {rpath} fresh={fresh} "
                                    f"loaded={bool(results)}")
                except Exception as e:
                    logger.error(f"[bg-job] load failed: {e}")
                    job.result_note = f"could not load report: {e}"
                if not results:
                    tail = (job.tail(1) or ['?'])[0][:120]
                    why = (f"exit {st}; no fresh saved report at {rpath}"
                           if st != 'done' else
                           f"finished but no saved report at {rpath}")
                    job.result_note = f"{why}. Last log line: {tail}"
                    self.notify(f"Analysis of {job.name} produced no "
                                f"workspace: {job.result_note} "
                                f"(log: {job.log_path})", timeout=30)
                    continue
                job.result_note = ("opened as workspace" if st == 'done' else
                                   f"opened (process exit was {st}, "
                                   "report found)")
                self._ws_analysis_running = False
                try:
                    if isinstance(self.screen, JobsScreen):
                        self.pop_screen()
                except Exception:
                    pass
                self._finish_workspace_creation(
                    job.path, job.mode, None, results, None)
            self._update_job_subtitle()
        def _create_workspace_from_path(self, path: str):
            """Phase 1 runs the (minutes-long) analysis in a thread so the
            UI stays responsive; phase 2 touches widgets on the UI thread."""
            if getattr(self, '_ws_analysis_running', False):
                self.notify("Another analysis is already running")
                return
            self._ws_analysis_running = True
            self.notify(f"Analyzing {Path(path).name}...")
            cfg = dict(self._analysis_config)
            mode = self.session.get('mode', 'auto')
            def _work():
                analyzer = None
                try:
                    from .analyzer import ReverseEngineerAnalyzer
                    analyzer = ReverseEngineerAnalyzer(
                        path,
                        output_dir=cfg['output_dir'],
                        limits=cfg['limits'],
                        max_functions=cfg['max_functions'],
                    )
                    results = analyzer.run_full_analysis(mode=mode)
                except Exception as e:
                    try:
                        if analyzer is not None:
                            analyzer.quit()
                    except Exception:
                        pass
                    self.call_from_thread(
                        self._finish_workspace_creation,
                        path, mode, None, None, e)
                    return
                self.call_from_thread(
                    self._finish_workspace_creation,
                    path, mode, analyzer, results, None)
            self.run_worker(_work, thread=True, exclusive=False,
                            name=f"analyze-{Path(path).name}")
        def _finish_workspace_creation(self, path, mode, analyzer,
                                       results, error):
            self._ws_analysis_running = False
            try:
                if error is not None:
                    raise error
                if results.get('error'):
                    self.notify(f"Analysis error: {results['error']}")
                    if analyzer is not None:
                        analyzer.quit()
                    return
                session = _prepare_session(results, analyzer)
                session['mode'] = mode
                free_gb = _detect_free_ram_gb()
                hot = free_gb >= 1.5 and analyzer is not None
                # Save current state before adding
                self._record_time_for_active_workspace()
                self._save_workspace_state(
                    self._workspaces[self._active_ws_idx])
                ws = Workspace(
                    binary_path=path,
                    binary_name=session.get('binary_name', '?'),
                    sha=session.get('sha256', '?'),
                    analysis_results=results,
                    session=session,
                    analyzer=analyzer if hot else None,
                    hot=hot,
                    created_at=time.time(),
                    panes_visible=dict(self._panes_visible),
                    layout_mode=self._layout_mode,
                    hide_libraries=self._hide_libraries,
                    expanded_mode=False,
                    selected={},
                    history=[],
                    history_idx=-1,
                    main_cols=dict(self._main_cols),
                    stack_ratio_idx=self._stack_ratio_idx,
                    active_since=None,
                )
                if not hot and analyzer is not None:
                    analyzer.quit()
                self._workspaces.append(ws)
                self._persist_workspaces()
                new_idx = len(self._workspaces) - 1
                self._switch_to_workspace(new_idx)
                mode_str = "hot" if hot else "cold"
                self.notify(
                    f"Workspace added: {ws.binary_name} ({mode_str})")
            except Exception as e:
                self._log_ui_error('workspace creation', e)
        def action_next_workspace(self):
            if len(self._workspaces) < 2:
                self.notify("Only one workspace")
                return
            new_idx = (self._active_ws_idx + 1) % len(self._workspaces)
            self._switch_to_workspace(new_idx)
        def action_prev_workspace(self):
            if len(self._workspaces) < 2:
                self.notify("Only one workspace")
                return
            new_idx = (self._active_ws_idx - 1) % len(self._workspaces)
            self._switch_to_workspace(new_idx)
        def _goto_workspace_n(self, n: int):
            if 1 <= n <= len(self._workspaces):
                self._switch_to_workspace(n - 1)
            else:
                self.notify(f"Workspace {n} does not exist")
        def action_goto_ws_1(self):
            self._goto_workspace_n(1)
        def action_goto_ws_2(self):
            self._goto_workspace_n(2)
        def action_goto_ws_3(self):
            self._goto_workspace_n(3)
        def action_goto_ws_4(self):
            self._goto_workspace_n(4)
        def action_goto_ws_5(self):
            self._goto_workspace_n(5)
        def action_goto_ws_6(self):
            self._goto_workspace_n(6)
        def action_goto_ws_7(self):
            self._goto_workspace_n(7)
        def action_goto_ws_8(self):
            self._goto_workspace_n(8)
        def action_goto_ws_9(self):
            self._goto_workspace_n(9)
        def action_close_workspace(self):
            if not self._workspaces:
                return
            n = len(self._workspaces)
            ws = self._workspaces[self._active_ws_idx]
            # Record time and shut down analyzer if hot
            self._record_time_for_active_workspace()
            if ws.analyzer is not None:
                try:
                    ws.analyzer.quit()
                except Exception:
                    pass
            self._workspaces.pop(self._active_ws_idx)
            if not self._workspaces:
                # Last workspace — exit
                self._persist_workspaces()
                try:
                    _save_workspaces_file({'active_idx': 0,
                                           'workspaces': []})
                except Exception:
                    pass
                self.exit()
                return
            new_idx = min(self._active_ws_idx, len(self._workspaces) - 1)
            # The closed workspace is gone: never save into the survivor.
            self._switch_to_workspace(new_idx, save_current=False, force=True)
            self._persist_workspaces()
            self.notify(f"Closed {ws.binary_name} ({n - 1} left)")
        def action_reload_analyzer(self):
            if self.analyzer is not None:
                self.notify("Analyzer already loaded")
                return
            ws = self._workspaces[self._active_ws_idx]
            self.notify(f"Reloading analyzer for {ws.binary_name}...")
            try:
                from .analyzer import ReverseEngineerAnalyzer
                cfg = self._analysis_config
                analyzer = ReverseEngineerAnalyzer(
                    ws.binary_path,
                    output_dir=cfg['output_dir'],
                    limits=cfg['limits'],
                    max_functions=cfg['max_functions'],
                )
                ws.analyzer = analyzer
                ws.hot = True
                self.analyzer = analyzer
                self.notify(f"Analyzer reloaded for {ws.binary_name}")
                if self._panes_visible.get('asm'):
                    self._render_disasm_for(self._get_selected_addr())
                if self._panes_visible.get('hex'):
                    self._render_hex_sidebar(self._get_selected_addr())
            except Exception as e:
                self.notify(f"Reload failed: {e}")
        def action_worktime_report(self):
            self.push_screen(WorkTimeReportScreen())
        # ----------------------------------------------------------
        # Onda 18 — F expand
        # ----------------------------------------------------------
        def action_toggle_expand(self):
            self._expanded_mode = not self._expanded_mode
            self._refresh_top_bar()
            state = 'ON' if self._expanded_mode else 'OFF'
            self.notify(f"Expand: {state}")
            if self.selected:
                self._show_ranking(self.selected)
        def _is_detail_focused(self) -> bool:
            try:
                return (self.focused is not None
                        and self.focused.id == 'detail-md')
            except Exception:
                return False
        def _pseudocode_limit(self) -> int:
            if self._expanded_mode:
                return 10000
            if self._is_detail_focused():
                return 1000
            return 150
        # ----------------------------------------------------------
        # P9 — _on_pt_scroll with display guard + asm+hex + focus pause
        # ----------------------------------------------------------
        def _on_pt_scroll(self, new_value):
            if not self._scroll_sync_on:
                return
            # Pause sync when the user is manually scrolling asm/hex
            focused_pane = self._focused_pane_name()
            if focused_pane in ('asm', 'hex'):
                return
            panels: List[str] = []
            if self._panes_visible.get('asm'):
                panels.extend(self._asm_panels_scroll())
            if self._panes_visible.get('hex'):
                panels.extend(self._hex_panels_scroll())
            if not panels:
                return
            try:
                det = self.query_one("#detail-pane", VerticalScroll)
                max_pt = max(1, det.max_scroll_y)
                if max_pt <= 0:
                    return
                ratio = min(1.0, max(0.0, new_value / max_pt))
                for sel in panels:
                    try:
                        side = self.query_one(sel, VerticalScroll)
                        if not side.display:
                            continue
                        max_side = max(1, side.max_scroll_y)
                        if max_side > 0:
                            side.scroll_to(
                                y=int(ratio * max_side), animate=False)
                    except Exception:
                        pass
            except Exception:
                pass
        # ----------------------------------------------------------
        # Onda 17 — clock (top-right) + TUI time tracking
        # ----------------------------------------------------------
        @staticmethod
        def _strip_markup(text: str) -> str:
            return re.sub(r'\[[^\]]*\]', '', text or '')
        def _update_top_bar_clock(self):
            try:
                bar = self.query_one("#top-bar", Static)
                base = getattr(self, '_top_bar_base', '') \
                    or self._build_top_bar_base()
                clock = time.strftime('%H:%M:%S')
                width = (bar.size.width if bar.size else 0) or 100
                visible = len(self._strip_markup(base))
                pad = max(1, width - visible - len(clock) - 2)
                bar.update(f"{base}{' ' * pad}{clock}")
            except Exception:
                pass
        def _record_tui_time(self):
            if getattr(self, '_tui_time_recorded', False):
                return
            self._tui_time_recorded = True
            # Record for active workspace
            self._record_time_for_active_workspace()
            # Record final session meta per SHA for the active workspace
            if self._sha and self._sha != '?':
                try:
                    meta = {}
                    if self.analyzer is not None:
                        meta = self.analyzer.get_session_meta()
                    else:
                        elapsed = time.time() - getattr(
                            self, '_tui_start', time.time())
                        meta = {'tui_seconds': round(elapsed, 2),
                                'total_seconds': round(elapsed, 2)}
                    prev = self._annotations.get_session_meta(
                        self._sha) or {}
                    meta['cumulative_seconds'] = (
                        prev.get('cumulative_seconds', 0)
                        + meta.get('total_seconds', 0))
                    self._annotations.set_session_meta(self._sha, meta)
                except Exception:
                    pass
        # ----------------------------------------------------------
        # Tree
        # ----------------------------------------------------------
        def _display_name(self, addr: str, default: str) -> str:
            if self._sha == '?':
                return default
            renamed = self._annotations.get_name(self._sha, addr)
            return renamed if renamed else default
        def _tag_prefix(self, addr: str) -> str:
            if self._sha == '?':
                return ''
            tag = self._annotations.get_tag(self._sha, addr)
            if tag == 'malicious':
                return '[red]*[/] '
            if tag == 'safe':
                return '[green]*[/] '
            if tag == 'suspect':
                return '[yellow]*[/] '
            if tag == 'analyzed':
                return '[cyan]*[/] '
            return ''
        def _build_tree(self, tree: Tree):
            self._building_tree = True
            try:
                tree.clear()
                tree.show_root = False
                chain = self.session['chain'] or {}
                mode = self.session.get('mode') or 'auto'
                entry_chain = self.session.get('entry_chain') or []
                tree.root.add_leaf("RESUME", data={'type': 'resume'})
                _dyn = self.raw.get('dynamic') or {}
                _vl = "VULNERABILITIES" + (
                    f" [{_dyn.get('backend', '?')}:{_dyn.get('status', '?')}]" if _dyn else "")
                tree.root.add_leaf(_vl, data={'type': 'vulns'})
                if mode in ('explore', 'analytic') and entry_chain:
                    flow_node = tree.root.add("EXECUTION FLOW", expand=True)
                    for i, hop in enumerate(entry_chain):
                        role = hop.get('role', 'intermediate')
                        name = hop.get('name') or hop.get('addr') or '?'
                        marker = '  ◄ start here' if role in (
                            'app_entry', 'dll_entry') else ''
                        flow_node.add_leaf(
                            f"{i}. {escape(name)} [{escape(role)}]{marker}",
                            data={'type': 'ranking',
                                  'function': name,
                                  'address': hop.get('addr', ''),
                                  'score': 0,
                                  'reasons': [
                                      f"Entry-chain hop {i}: {role}"]})
                capabilities = self._build_capabilities()
                if capabilities:
                    caps_node = tree.root.add(
                        f"CAPABILITIES ({len(capabilities)})",
                        expand=False)
                    for family, items in capabilities:
                        family_node = caps_node.add(
                            f"{family} ({len(items)})", expand=False)
                        for fn in items:
                            addr = fn.get('address', '')
                            name = self._display_name(
                                addr, fn.get('name', '?'))
                            family_node.add_leaf(
                                escape(name[:60]),
                                data={'type': 'ranking',
                                      'function': fn.get('name', '?'),
                                      'address': addr,
                                      'score': fn.get('score', 0),
                                      'reasons': fn.get('reasons', [])})
                if chain.get('phases') and mode in (
                        'malware', 'auto', 'analytic'):
                    chain_node = tree.root.add(
                        "ATTACK CHAIN", expand=True)
                    for phase in chain['phases']:
                        label = (f"{escape(phase['label'])} "
                                 f"({len(phase['steps'])})")
                        phase_node = chain_node.add(label, expand=False)
                        for step in phase['steps']:
                            detail = step.get('detail', '?')
                            conf = step.get('confidence', '?')
                            phase_node.add_leaf(
                                f"[{escape(conf)}] "
                                f"{escape(detail[:60])}",
                                data={'type': 'chain_step',
                                      'detail': detail,
                                      'confidence': conf,
                                      'phase': phase['phase']})
                ranking = self.session['ranking']
                if ranking:
                    scored = [r for r in ranking
                              if (r.get('score') or 0) > 0]
                    unscored = [r for r in ranking
                                if (r.get('score') or 0) <= 0]
                    if scored:
                        rank_node = tree.root.add(
                            f"START HERE ({len(scored)}) "
                            f"#1..#{len(scored)}",
                            expand=True)
                        for i, item in enumerate(scored, 1):
                            addr = item.get('address', '')
                            display = self._display_name(
                                addr, item['function'])
                            tag_pfx = self._tag_prefix(addr)
                            label = (f"{i:3d}. [{item['score']:5.1f}] "
                                     f"{tag_pfx}"
                                     f"{escape(display[:40])}")
                            rank_node.add_leaf(
                                label,
                                data={'type': 'ranking',
                                      'function': item['function'],
                                      'address': addr,
                                      'score': item['score'],
                                      'reasons': item.get('reasons', [])})
                    if unscored:
                        start = len(scored) + 1
                        end = len(ranking)
                        all_node = tree.root.add(
                            f"ALL FUNCTIONS ({len(unscored)}) "
                            f"#{start}..#{end}",
                            expand=False)
                        for i, item in enumerate(unscored, start):
                            addr = item.get('address', '')
                            display = self._display_name(
                                addr, item['function'])
                            tag_pfx = self._tag_prefix(addr)
                            label = (f"{i:3d}. {tag_pfx}"
                                     f"{escape(display[:40])}")
                            all_node.add_leaf(
                                label,
                                data={'type': 'ranking',
                                      'function': item['function'],
                                      'address': addr,
                                      'score': item.get('score', 0),
                                      'reasons': item.get('reasons', [])})
                else:
                    if self.session.get('legacy_corrupt'):
                        tree.root.add_leaf(
                            "Legacy corrupt JSON — re-run: "
                            "rpda --tui <binary>")
                    else:
                        tree.root.add_leaf("No functions available")
            finally:
                self._building_tree = False
        def _refresh_tree(self):
            tree = self.query_one("#chain-tree", Tree)
            self._build_tree(tree)
            tree.focus()
        def _build_capabilities(self) -> List:
            if self._capabilities_cache is not None:
                return self._capabilities_cache
            out = []
            function_rows = self.session.get('functions') or []
            for family, apis in CAPABILITY_FAMILIES.items():
                api_set = {api.lower() for api in apis}
                matched = []
                for fn in function_rows:
                    if self._origin_hidden(fn):
                        continue
                    calls = set(
                        str(call).lower()
                        for call in (
                            (fn.get('external_calls') or [])
                            + (fn.get('imports') or [])
                            + (fn.get('calls') or [])
                        )
                    )
                    if calls & api_set:
                        matched.append({
                            'name': fn.get('name', '?'),
                            'address': fn.get('address', '?'),
                            'score': 0,
                            'reasons': [
                                call for call in sorted(calls & api_set)
                            ],
                        })
                if matched:
                    out.append((family, matched))
            self._capabilities_cache = out
            return out
        def _origin_hidden(self, fn: Dict) -> bool:
            if not getattr(self, '_hide_libraries', False):
                return False
            return (fn.get('origin') or 'unknown') in (
                'crt', 'framework', 'library')
        def action_toggle_library_filter(self):
            self._hide_libraries = not getattr(
                self, '_hide_libraries', False)
            state = 'hidden' if self._hide_libraries else 'shown'
            self.notify(f"CRT/framework/library functions {state}")
            self._capabilities_cache = None
            self._refresh_tree()
        def on_tree_node_selected(self, event: Tree.NodeSelected):
            data = event.node.data
            if not isinstance(data, dict):
                return
            node_type = data.get('type')
            if node_type not in ('ranking', 'chain_step', 'resume', 'vulns'):
                return
            self._push_history(data)
            self.selected = data
            if node_type == 'ranking':
                self._show_ranking(data)
            elif node_type == 'chain_step':
                self._show_chain_step(data)
            elif node_type == 'resume':
                self._show_resume(data)
            elif node_type == 'vulns':
                self._show_vulns(data)
        def on_tree_node_highlighted(self, event: Tree.NodeHighlighted):
            if getattr(self, '_building_tree', False):
                return
            data = event.node.data
            if not isinstance(data, dict):
                return
            node_type = data.get('type')
            if node_type not in ('ranking', 'chain_step', 'resume', 'vulns'):
                return
            self.selected = data
            if node_type == 'ranking':
                self._show_ranking(data)
            elif node_type == 'chain_step':
                self._show_chain_step(data)
            elif node_type == 'resume':
                self._show_resume(data)
            elif node_type == 'vulns':
                self._show_vulns(data)
        # ----------------------------------------------------------
        # Rendering
        # ----------------------------------------------------------
        def _show_ranking(self, data: Dict):
            fn = self._find_function(data['address'])
            addr = data['address']
            display = self._display_name(addr, data['function'])
            md = [f"### {display}"]
            if display != data['function']:
                md.append(f"*({data['function']})*")
            md.append(f"**Address**: `{addr}`")
            if fn:
                origin = fn.get('origin') or 'unknown'
                confidence = fn.get('origin_confidence') or 0.0
                framework_name = fn.get('framework_name')
                origin_label = (
                    f"{origin} ({framework_name})"
                    if framework_name else origin
                )
                md.append(
                    f"**Origin**: {origin_label} "
                    f"(confidence {float(confidence):.2f})")
                evidence = fn.get('origin_evidence') or []
                if evidence:
                    md.append("**Origin evidence**:")
                    for item in evidence[:5]:
                        md.append(f"- {item}")
            if (data.get('score') or 0) > 0:
                md.append(f"**Score**: {data['score']}")
            else:
                md.append(
                    "**Score**: *(unranked — no suspicious artifacts)*")
            if self._sha != '?':
                tag = self._annotations.get_tag(self._sha, addr)
                if tag:
                    md.append(f"**Tag**: {tag}")
                comment = self._annotations.get_comment(self._sha, addr)
                if comment:
                    md.append(f"**Comment**: *{comment}*")
                vr = self._annotations.get_var_renames(self._sha, addr)
                if vr:
                    md.append("**Var renames**:")
                    for old, new in vr.items():
                        md.append(f"- `{old}` -> `{new}`")
            if data.get('reasons'):
                md.append("**Why interesting**:")
                for r in data['reasons']:
                    md.append(f"- {r}")
            if fn:
                _dv = [v for v in (fn.get('vulnerabilities') or [])
                       if isinstance(v, dict) and not v.get('suppressed_by')
                       and v.get('dynamic_status')]
                if _dv:
                    _d = self.raw.get('dynamic') or {}
                    md.append(f"**Dynamic verification** "
                              f"({_d.get('backend', '?')}, sandbox "
                              f"{_d.get('sandbox', '?')}):")
                    for v in _dv[:8]:
                        ev = (v.get('dynamic_evidence') or [''])[0]
                        md.append(f"- **{v['dynamic_status']}** "
                                  f"[{v.get('triage')}] {v.get('type')} — {ev}")
            if fn:
                code = fn.get('code_lines') or []
                decompiler = fn.get('decompiler_used', '?')
                lc = (self._annotations.get_line_comments(
                    self._sha, addr) if self._sha != '?' else {})
                vr = (self._annotations.get_var_renames(
                    self._sha, addr) if self._sha != '?' else {})
                limit = self._pseudocode_limit()
                rendered = apply_var_renames(code[:limit], vr)
                md.append(f"\n**Pseudocode** "
                          f"({decompiler}, {len(code)} lines):")
                md.append("```c")
                for i, line in enumerate(rendered, start=1):
                    if len(line) > 100:
                        chunks = [line[j:j + 100]
                                  for j in range(0, len(line), 100)]
                        md.append(f"{i:4d}  {chunks[0]}")
                        for chunk in chunks[1:]:
                            md.append(f"      {chunk}")
                    else:
                        md.append(f"{i:4d}  {line}")
                    cmt = lc.get(str(i))
                    if cmt:
                        md.append(f"      // [rpda] {cmt}")
                if len(code) > limit:
                    if limit < 10000:
                        hint = ("focus detail panel for more, "
                                "or press F to expand all")
                        md.append(
                            f"      // ... ({len(code) - limit} more lines "
                            f"— {hint})")
                    else:
                        md.append(
                            f"      // ... ({len(code) - limit} more lines)")
                md.append("```")
            md.append("\n*1-5=toggle | X=close | G=find | F=expand | "
                      "w=layout | v=asm | b=hex | B=hex-full | "
                      "D=editor | I=import | -/= resize*")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
            if self._panes_visible.get('asm'):
                self._render_disasm_for(addr)
            if self._panes_visible.get('hex'):
                self._render_hex_sidebar(addr)
        def _show_chain_step(self, data: Dict):
            md = [
                f"### Phase: {data.get('phase', '?')}",
                f"**Detail**: {data['detail']}",
                f"**Confidence**: {data['confidence']}",
            ]
            self.query_one("#detail-md", Markdown).update("\n".join(md))
            if self._panes_visible.get('asm'):
                self._render_disasm_for(None)
            if self._panes_visible.get('hex'):
                self._render_hex_sidebar(None)
        def _update_detail_default(self):
            md = self._default_detail_md()
            md.append("\n*Select an item from the tree.*")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        def _default_detail_md(self) -> List[str]:
            md = [f"### {self.session['binary_name']}"]
            md.append(f"**Path**: `{self.session['binary_path']}`")
            md.append(f"**SHA256**: `{self.session['sha256']}`")
            md.append(f"\n**Verdict**: {self.session['verdict']} "
                      f"(score {self.session['score']:.1f})")
            re_ctx = self.raw.get('re_context') or {}
            toolchain = re_ctx.get('toolchain') or {}
            identity = re_ctx.get('program_identity') or {}
            md.append("\n**BINARY OVERVIEW**")
            md.append(f"- **Type**: {identity.get('kind') or '?'}")
            md.append(
                f"- **Toolchain**: "
                f"{toolchain.get('compiler') or 'unknown'}")
            md.append(
                f"- **Architecture**: "
                f"{toolchain.get('arch') or 'unknown'}")
            role_hints = identity.get('role_hints') or []
            if role_hints:
                md.append(
                    "- **Behavior hints**: "
                    + ", ".join(
                        item.get('name', '?') for item in role_hints))
            capability_evidence = identity.get('capability_evidence') or {}
            if capability_evidence:
                md.append(
                    "- **Imported capabilities**: "
                    + ", ".join(
                        f"{family} ({len(apis)})"
                        for family, apis in sorted(
                            capability_evidence.items())))
            summary = self.session.get('framework_summary') or {}
            counts = summary.get('counts') or {}
            md.append(
                "- **Origin**: "
                f"app={counts.get('app', 0)}, "
                f"framework={counts.get('framework', 0)}, "
                f"library={counts.get('library', 0)}, "
                f"crt={counts.get('crt', 0)}, "
                f"unknown={counts.get('unknown', 0)}")
            quality = self.session.get('analysis_quality') or {}
            function_quality = quality.get('functions') or {}
            graph_quality = quality.get('call_graph') or {}
            if function_quality:
                md.append(
                    "- **Coverage**: "
                    f"{function_quality.get('analyzed', 0)}/"
                    f"{function_quality.get('discovered', 0)} functions "
                    f"analyzed; {graph_quality.get('edge_count', 0)} "
                    "call-graph edges")
            if self.session.get('entry_chain'):
                first = self.session['entry_chain'][-1]
                md.append(
                    f"- **Suggested first look**: "
                    f"`{first.get('name') or first.get('addr') or '?'} "
                    f"@ {first.get('addr') or '?'}`")
            if self.session.get('reasons'):
                md.append("\n**Top signals**:")
                for r in self.session['reasons'][:5]:
                    md.append(f"- {r}")
            return md
        # ----------------------------------------------------------
        # RESUME — everything the TUI shows + everything the log prints
        # ----------------------------------------------------------
        def _resume_report_text(self) -> str:
            """The full text report printed in the terminal log. Cached."""
            cached = getattr(self, '_resume_text_cache', None)
            if cached is not None and cached[0] == id(self.raw):
                return cached[1]
            try:
                if self.analyzer is not None:
                    text = self.analyzer.generate_detailed_report(self.raw)
                else:
                    # Opened from the DB (--show --tui): no live analyzer.
                    # The report only needs `mitigations` and two helpers.
                    from .reporting import ReportMixin
                    shim = object.__new__(
                        type('_ReportShim', (ReportMixin,), {}))
                    shim.mitigations = self.raw.get('mitigations') or {}
                    text = shim.generate_detailed_report(self.raw)
            except Exception as e:
                text = f"(full report unavailable: {type(e).__name__}: {e})"
            self._resume_text_cache = (id(self.raw), text)
            return text
        def _show_resume(self, data: Optional[Dict] = None):
            from .mdformat import report_to_markdown
            md = self._default_detail_md()
            md.append("\n---\n")
            md.append("# Full report")
            md.append("*Same content as the report printed in the rpda log.*")
            md.append("")
            md.append(report_to_markdown(self._resume_report_text()))
            self.query_one("#detail-md", Markdown).update("\n".join(md))
            if self._panes_visible.get('asm'):
                self._render_disasm_for(None)
            if self._panes_visible.get('hex'):
                self._render_hex_sidebar(None)
        def _show_vulns(self, data: Optional[Dict] = None):
            from .vulnreport import render_markdown
            try:
                md = render_markdown(self.raw)
            except Exception as e:
                md = [f"*(vulnerability section unavailable: {type(e).__name__}: {e})*"]
            self.query_one("#detail-md", Markdown).update("\n".join(md))
            if self._panes_visible.get('asm'):
                self._render_disasm_for(None)
            if self._panes_visible.get('hex'):
                self._render_hex_sidebar(None)
        # ----------------------------------------------------------
        # P5 + P7 — _update_ioc_pane (MITRE at the top + refresh)
        # ----------------------------------------------------------
        def _update_ioc_pane(self):
            md = []
            mitre = self.session.get('mitre') or []
            if mitre:
                md.append("**MITRE ATT&CK**:")
                for m in mitre:
                    md.append(f"- `{m}`")
                md.append("")
            iocs = self.session['iocs']
            total = 0
            for kind, items in iocs.items():
                if not isinstance(items, list) or not items:
                    continue
                total += len(items)
                md.append(f"**{kind.capitalize()}** ({len(items)}):")
                for it in items[:5]:
                    v = it.get('value', '?') if isinstance(it, dict) \
                        else str(it)
                    md.append(f"- `{v[:80]}`")
            hashes = iocs.get('hashes') or {}
            if isinstance(hashes, dict):
                for k, items in hashes.items():
                    if isinstance(items, list) and items:
                        total += len(items)
                        md.append(f"**{k.upper()}** ({len(items)}):")
                        for it in items[:3]:
                            v = it.get('value', '?') \
                                if isinstance(it, dict) else str(it)
                            md.append(f"- `{v}`")
            if total == 0 and not mitre:
                md.append("*No IOCs.*")
            try:
                w = self.query_one("#ioc-md", Markdown)
                w.update("\n".join(md))
                try:
                    w.refresh(layout=True)
                except Exception:
                    pass
            except Exception:
                pass
        def _find_function(self, addr: str) -> Optional[Dict]:
            if self._fn_by_addr is None:
                self._fn_by_addr = {
                    fn.get('address'): fn
                    for fn in self.session.get('functions', [])
                }
            return self._fn_by_addr.get(addr)
        # ----------------------------------------------------------
        # Onda 17 — flexible function search (address / #rank / name)
        # ----------------------------------------------------------
        def _resolve_function_query(self, query: str) -> List[Dict]:
            q = (query or '').strip()
            if not q:
                return []
            ranking = self.session.get('ranking') or []
            if not ranking:
                return []
            rank_q = q.lstrip('#').strip()
            if rank_q.isdigit():
                n = int(rank_q)
                if 1 <= n <= len(ranking):
                    return [ranking[n - 1]]
                return []
            if q.lower().startswith('0x'):
                try:
                    addr = hex(int(q, 16))
                except (ValueError, OverflowError):
                    return []
                return [r for r in ranking if r.get('address') == addr]
            ql = q.lower()
            exact: List[Dict] = []
            prefix: List[Dict] = []
            contains: List[Dict] = []
            for item in ranking:
                addr = (item.get('address') or '')
                orig = (item.get('function') or '')
                try:
                    display = self._display_name(addr, orig) or ''
                except Exception:
                    display = orig
                candidates = [h.lower() for h in
                              (display, orig, addr) if h]
                if any(h == ql for h in candidates):
                    exact.append(item)
                elif any(h.startswith(ql) for h in candidates):
                    prefix.append(item)
                elif any(ql in h for h in candidates):
                    contains.append(item)
            return exact + prefix + contains
        def _sync_tree_cursor(self, addr: str):
            if not addr:
                return
            try:
                tree = self.query_one("#chain-tree", Tree)
            except Exception:
                return
            target_node = None
            def _walk(node):
                nonlocal target_node
                if target_node is not None or node is None:
                    return
                if node.data and node.data.get('address') == addr:
                    target_node = node
                    return
                try:
                    children = list(node.children)
                except Exception:
                    children = []
                for child in children:
                    _walk(child)
                    if target_node is not None:
                        return
            _walk(tree.root)
            if target_node is not None:
                try:
                    tree.move_cursor(target_node)
                except Exception:
                    pass
        def _jump_to_function(self, item: Dict):
            if not item:
                return
            addr = item.get('address', '') or ''
            data = {
                'type': 'ranking',
                'function': item.get('function', '?'),
                'address': addr,
                'score': item.get('score', 0) or 0,
                'reasons': item.get('reasons', []) or [],
            }
            self._push_history(data)
            self.selected = data
            self._show_ranking(data)
            self._sync_tree_cursor(addr)
            display = self._display_name(addr, data['function'])
            self.notify(f"Jumped: {display} @ {addr}")
        # ----------------------------------------------------------
        # Pane navigation — T12
        # ----------------------------------------------------------
        def _pane_widgets(self) -> List:
            out = []
            for sel in self._PANE_ORDER:
                try:
                    w = self.query_one(sel)
                    p = w
                    visible = True
                    while p is not None:
                        if hasattr(p, 'display') and not p.display:
                            visible = False
                            break
                        p = p.parent
                    if visible:
                        out.append(w)
                except Exception:
                    pass
            return out
        def _current_pane_idx(self, panes: List) -> int:
            focused = self.focused
            while focused is not None:
                if focused in panes:
                    return panes.index(focused)
                focused = focused.parent
            return -1
        def action_pane_next(self):
            panes = self._pane_widgets()
            if not panes:
                return
            idx = self._current_pane_idx(panes)
            panes[(idx + 1) % len(panes)].focus()
        def action_pane_prev(self):
            panes = self._pane_widgets()
            if not panes:
                return
            idx = self._current_pane_idx(panes)
            panes[(idx - 1) % len(panes)].focus()
        # ----------------------------------------------------------
        # History
        # ----------------------------------------------------------
        def _push_history(self, item: Dict):
            if (self._history_idx >= 0
                    and self._history_idx < len(self._history)
                    and self._history[self._history_idx] == item):
                return
            self._history = self._history[:self._history_idx + 1]
            self._history.append(item)
            self._history_idx = len(self._history) - 1
        def action_history_back(self):
            if self._history_idx <= 0:
                self.notify("No back history")
                return
            self._history_idx -= 1
            self._apply_history_item(self._history[self._history_idx])
        def action_history_forward(self):
            if self._history_idx >= len(self._history) - 1:
                self.notify("No forward history")
                return
            self._history_idx += 1
            self._apply_history_item(self._history[self._history_idx])
        def _apply_history_item(self, item: Dict):
            self.selected = item
            if item.get('type') == 'ranking':
                self._show_ranking(item)
            elif item.get('type') == 'chain_step':
                self._show_chain_step(item)
            elif item.get('type') == 'resume':
                self._show_resume(item)
            elif item.get('type') == 'vulns':
                self._show_vulns(item)
            addr = item.get('address')
            if self._panes_visible.get('asm'):
                self._render_disasm_for(addr)
            if self._panes_visible.get('hex'):
                self._render_hex_sidebar(addr)
        # ----------------------------------------------------------
        # Basic actions
        # ----------------------------------------------------------
        def _stop_background_jobs(self):
            mgr = getattr(self, '_job_mgr', None)
            if mgr is not None:
                try:
                    mgr.cancel_all()
                except Exception:
                    pass
        def action_quit(self):
            self._record_tui_time()
            self._persist_workspaces()
            self._stop_background_jobs()
            self.exit()
        def action_quit_force(self):
            self._record_tui_time()
            self._persist_workspaces()
            self._stop_background_jobs()
            self.exit()
        def action_help(self):
            self.push_screen(HelpScreen())
        def action_search(self):
            self.push_screen(SearchScreen(self.session))
        def action_find_import(self):
            imports = []
            import_export = self.session.get('import_export') or {}
            for line in import_export.get('imports') or []:
                if not isinstance(line, str):
                    continue
                match = re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)\b', line)
                if match:
                    symbol = match.group(1)
                    if symbol not in imports:
                        imports.append(symbol)
            for family, apis in CAPABILITY_FAMILIES.items():
                for api in apis:
                    if api not in imports:
                        imports.append(api)
            if not imports:
                self.notify("No imports available")
                return
            called_by: Dict[str, List[Dict]] = {}
            for fn in self.session.get('functions') or []:
                calls = set(
                    str(call).lower()
                    for call in (
                        (fn.get('external_calls') or [])
                        + (fn.get('imports') or [])
                        + (fn.get('calls') or [])
                    )
                )
                for call in calls:
                    called_by.setdefault(call, []).append({
                        'addr': fn.get('address', ''),
                        'name': fn.get('name', '?'),
                    })
            def on_close(value):
                if not value:
                    return
                addr = value.get('address')
                data = {
                    'type': 'ranking',
                    'function': value.get('function') or '?',
                    'address': addr,
                    'score': 0,
                    'reasons': [],
                }
                self._push_history(data)
                self.selected = data
                self._show_ranking(data)
                self._sync_tree_cursor(addr)
            self.push_screen(
                ImportPickerScreen(
                    sorted(set(imports),
                           key=lambda value: value.lower()),
                    called_by,
                    self._display_name),
                on_close,
            )
        def action_ghidra_goto(self):
            addr = self.selected.get('address') or ''
            if not addr:
                self.notify("No address selected")
                return
            msg = f"goto {addr}"
            try:
                self.copy_to_clipboard(msg)
                self.notify(f"Copied: {msg}")
            except Exception:
                self.notify(f"Address: {addr}")
        def action_copy_details(self):
            if not self.selected:
                self.notify("Nothing selected")
                return
            try:
                text = json.dumps(self.selected, indent=2, default=str)
                self.copy_to_clipboard(text)
                self.notify("Details copied")
            except Exception as e:
                self.notify(f"Copy failed: {e}")
        def action_diff(self):
            sha = self.session.get('sha256')
            if not sha or sha == '?':
                self.notify("No SHA256 available for diff")
                return
            try:
                from .storage import ReportStore
                store = ReportStore()
                baseline = store.load(sha)
                if not baseline:
                    self.notify(f"No baseline in DB for {sha[:16]}")
                    return
                if self.analyzer is None:
                    self.notify("Diff requires live analyzer")
                    return
                delta = self.analyzer.compare_analyses(
                    str(store.reports_dir / f"{sha}.json"),
                    self.raw,
                )
                s = delta['summary']
                md = ["### Diff vs. previous analysis"]
                md.append(f"**Baseline**: {s['baseline_total']} | "
                          f"**Current**: {s['current_total']} | "
                          f"**New**: {s['new']} | **Fixed**: {s['fixed']}")
                if delta['new']:
                    md.append("\n**New**:")
                    for v in delta['new'][:10]:
                        md.append(
                            f"- [{v.get('severity', 0):.1f}] "
                            f"{v.get('type', '?')} - "
                            f"{v.get('function', '?')}")
                if delta['fixed']:
                    md.append("\n**Fixed**:")
                    for v in delta['fixed'][:10]:
                        md.append(
                            f"- [{v.get('severity', 0):.1f}] "
                            f"{v.get('type', '?')} - "
                            f"{v.get('function', '?')}")
                self.query_one("#detail-md", Markdown).update(
                    "\n".join(md))
            except Exception as e:
                self.notify(f"Diff failed: {e}")
        # ----------------------------------------------------------
        # Selection helper — T3
        # ----------------------------------------------------------
        def _require_selection(self) -> Optional[str]:
            try:
                tree = self.query_one("#chain-tree", Tree)
                node = tree.cursor_node
                if (node and node.data
                        and node.data.get('type') == 'ranking'):
                    self.selected = node.data
                    addr = node.data.get('address')
                    if addr:
                        return addr
            except Exception:
                pass
            if self.selected and self.selected.get('type') == 'ranking':
                addr = self.selected.get('address')
                if addr:
                    return addr
            self.notify(
                "No function selected — press Enter on a function")
            return None
        # ----------------------------------------------------------
        # Annotations — T1
        # ----------------------------------------------------------
        def action_add_comment(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_comment(self._sha, addr) or ''
            def on_close(value):
                if value is None:
                    return
                self._annotations.set_comment(self._sha, addr, value)
                self.notify(f"Comment saved for {addr}")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(
                PromptScreen(f"Comment for {addr}", "note...", current),
                on_close,
            )
        def action_rename_function(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_name(self._sha, addr) or ''
            def on_close(value):
                if value is None:
                    return
                self._annotations.set_name(self._sha, addr, value)
                self.notify(f"Renamed {addr} -> {value or '(cleared)'}")
                self._refresh_tree()
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(
                PromptScreen(f"Rename {addr}", "new_name", current),
                on_close,
            )
        def action_cycle_tag(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_tag(self._sha, addr)
            try:
                idx = self._TAG_CYCLE.index(current)
            except ValueError:
                idx = 0
            next_tag = self._TAG_CYCLE[
                (idx + 1) % len(self._TAG_CYCLE)]
            self._annotations.set_tag(self._sha, addr, next_tag or '')
            self.notify(f"Tag: {next_tag or '(cleared)'}")
            self._refresh_tree()
            if self.selected.get('type') == 'ranking':
                self._show_ranking(self.selected)
        def action_add_line_comment(self):
            addr = self._require_selection()
            if not addr:
                return
            def on_close(value):
                if value is None:
                    return
                text = (value or '').strip()
                if not text:
                    return
                m = re.match(r'^\s*(\d+)\s*[:=]\s*(.*)$', text)
                if not m:
                    self.notify("Format: <line>: <comment>")
                    return
                line_no = int(m.group(1))
                comment = m.group(2).strip()
                self._annotations.set_line_comment(
                    self._sha, addr, line_no, comment)
                self.notify(f"Line {line_no} comment saved")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(
                PromptScreen(
                    f"Line comment for {addr} - <line>: <text>",
                    "5: decrypt loop", ""),
                on_close,
            )
        def action_rename_var(self):
            addr = self._require_selection()
            if not addr:
                return
            def on_close(value):
                if value is None:
                    return
                text = (value or '').strip()
                if not text:
                    return
                parts = text.split(None, 1)
                if len(parts) < 2:
                    self.notify("Format: <old_var> <new_var>")
                    return
                old, new = parts[0], parts[1].strip()
                self._annotations.set_var_rename(
                    self._sha, addr, old, new)
                self.notify(f"Renamed var {old} -> {new}")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(
                PromptScreen(
                    f"Var rename for {addr} - <old> <new>",
                    "arg_0 buffer", ""),
                on_close,
            )
        # ----------------------------------------------------------
        # Go to function — address / #rank / name (Onda 17)
        # ----------------------------------------------------------
        def action_goto_address(self):
            def on_close(value):
                if value is None:
                    return
                text = (value or '').strip()
                if not text:
                    return
                matches = self._resolve_function_query(text)
                if not matches:
                    self.notify(f"No function matched: {text}")
                    return
                if len(matches) == 1:
                    self._jump_to_function(matches[0])
                    return
                def on_pick(picked):
                    if picked:
                        self._jump_to_function(picked)
                self.push_screen(
                    FunctionPickerScreen(
                        matches, self._display_name, self._tag_prefix),
                    on_pick,
                )
            self.push_screen(
                PromptScreen(
                    "Go to function — address, #rank, or name",
                    "0x1800011a4 | #3 | PlayGame", ""),
                on_close,
            )
        # ----------------------------------------------------------
        # Yank + xrefs
        # ----------------------------------------------------------
        def action_yank_pseudocode(self):
            if not self.selected:
                self.notify("Nothing selected")
                return
            addr = self.selected.get('address') or ''
            fn = self._find_function(addr) if addr else None
            if not fn:
                self.notify("No function selected")
                return
            code = fn.get('code_lines') or []
            if not code:
                self.notify("No pseudocode")
                return
            vr = (self._annotations.get_var_renames(self._sha, addr)
                  if self._sha != '?' else {})
            rendered = apply_var_renames(code, vr)
            try:
                self.copy_to_clipboard('\n'.join(rendered))
                self.notify(f"Yanked {len(rendered)} lines")
            except Exception as e:
                self.notify(f"Clipboard failed: {e}")
        def action_show_xrefs(self):
            if not self.selected:
                self.notify("Nothing selected")
                return
            addr = self.selected.get('address') or ''
            if not addr:
                self.notify("Selection has no address")
                return
            cg = self.session.get('call_graph') or {}
            if not cg or (not cg.get('forward')
                          and not cg.get('reverse')):
                self.notify(
                    "Call graph not available "
                    "(loaded from JSON — no live analyzer)")
                return
            fwd = cg.get('forward') or {}
            rev = cg.get('reverse') or {}
            callers = sorted(rev.get(addr, []))
            callees = sorted(fwd.get(addr, []))
            md = [f"### Xrefs for `{addr}`"]
            md.append(f"\n**Callers ({len(callers)})**:")
            if not callers:
                md.append("*(none — likely an export)*")
            for c in callers[:15]:
                fn = self._find_function(c)
                name = self._display_name(
                    c, fn.get('name', c) if fn else c)
                md.append(f"- `{c}`  {name}")
            md.append(f"\n**Callees ({len(callees)})**:")
            if not callees:
                md.append("*(none — likely a leaf function)*")
            for c in callees[:15]:
                fn = self._find_function(c)
                name = self._display_name(
                    c, fn.get('name', c) if fn else c)
                md.append(f"- `{c}`  {name}")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        # ----------------------------------------------------------
        # Sidebar panels (ASM / HEX) — multi-container
        # ----------------------------------------------------------
        def _asm_panels_content(self) -> List[str]:
            """IDs of the Static widgets that hold ASM text (for update())."""
            return ['#sidebar-asm-panel', '#stack-asm-panel']
        def _hex_panels_content(self) -> List[str]:
            """IDs of the Static widgets that hold HEX text (for update())."""
            return ['#sidebar-hex-panel', '#stack-hex-panel']
        def _asm_panels_scroll(self) -> List[str]:
            """IDs of the VerticalScroll wrappers (for scroll sync)."""
            return ['#sidebar-asm-scroll', '#stack-asm-scroll']
        def _hex_panels_scroll(self) -> List[str]:
            """IDs of the VerticalScroll wrappers (for scroll sync)."""
            return ['#sidebar-hex-scroll', '#stack-hex-scroll']
        def _format_disasm(self, addr: Optional[str]) -> str:
            if not addr:
                return "(no function selected)"
            if self.analyzer is None:
                return (
                    "ASM requires live analyzer.\n"
                    "Press Ctrl+L to reload, or re-run: "
                    "rpda --tui <binary>")
            try:
                ops = self.analyzer._get_disasm_ops(addr)
            except Exception as e:
                return f"Disasm failed: {e}"
            if not ops:
                return "(no disasm available)"
            asm_comments = (
                self._annotations.get_asm_comments(self._sha, addr)
                if self._sha != '?' else {})
            lines = []
            for op in ops:
                a = op.get('addr', 0)
                try:
                    a_int = int(a) if not isinstance(a, str) \
                        else int(a, 0)
                    addr_s = f"{a_int:08x}"
                    addr_hex = f"0x{a_int:x}"
                except Exception:
                    addr_s = str(a)
                    addr_hex = str(a)
                b = (op.get('bytes', '') or '')[:20]
                d = op.get('disasm', '') or ''
                line = f"{addr_s}  {b:<20}  {d}"
                j = op.get('jump')
                if j:
                    try:
                        line += f"  -> {int(j):x}"
                    except Exception:
                        line += f"  -> {j}"
                cmt = op.get('comment') or asm_comments.get(addr_hex)
                if cmt:
                    line += f"  ; {cmt}"
                lines.append(line)
            return '\n'.join(lines)
        def _format_hex(self, addr: Optional[str],
                        n: int = 512) -> str:
            if not addr:
                return "(no function selected)"
            if isinstance(addr, str) and addr.startswith("IL_"):
                return (
                    "(managed method — IL_ pseudo-address, "
                    "no native hex)")
            if self.analyzer is None:
                return (
                    "HEX requires live analyzer.\n"
                    "Press Ctrl+L to reload, or re-run: "
                    "rpda --tui <binary>")
            try:
                if isinstance(addr, str) and addr.lower().startswith('0x'):
                    addr_int = int(addr, 16)
                elif isinstance(addr, str):
                    addr_int = int(addr, 16)
                else:
                    addr_int = int(addr)
            except (ValueError, TypeError):
                return f"Invalid address: {addr}"
            try:
                data = self.analyzer._read_bytes_at(
                    addr_int, n, cap=n)
            except Exception as e:
                return f"Read failed: {e}"
            if not data:
                return f"(no data at 0x{addr_int:x})"
            lines = []
            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                hex_part = ' '.join(f'{b:02x}' for b in chunk)
                hex_padded = hex_part.ljust(48)
                ascii_part = ''.join(
                    chr(b) if 32 <= b < 127 else '.'
                    for b in chunk)
                lines.append(
                    f"{addr_int + i:08x}  {hex_padded} "
                    f"|{ascii_part}|")
            return '\n'.join(lines)
        def _render_disasm_for(self, addr: Optional[str]):
            if not self._panes_visible.get('asm'):
                return
            text = self._format_disasm(addr)
            for sel in self._asm_panels_content():
                try:
                    w = self.query_one(sel, Static)
                    w.update(text)
                except Exception:
                    pass
        def _render_hex_sidebar(self, addr: Optional[str],
                                n: int = 512):
            if not self._panes_visible.get('hex'):
                return
            text = self._format_hex(addr, n)
            for sel in self._hex_panels_content():
                try:
                    w = self.query_one(sel, Static)
                    w.update(text)
                except Exception:
                    pass
        # ----------------------------------------------------------
        # Pane toggles + layout rebuild
        # ----------------------------------------------------------
        def _set_display(self, sel: str, on: bool):
            try:
                w = self.query_one(sel)
                w.display = on
            except Exception:
                pass
        def _rebuild_layout(self):
            grid = self.query_one("#main-grid")
            panes = self._panes_visible
            mode = self._layout_mode
            for c in ('sidebar-on', 'stack-on', 'layout-focus',
                      'layout-bottom-v', 'layout-bottom-h'):
                try:
                    grid.remove_class(c)
                except Exception:
                    pass
            show_sidebar = (mode == 'sidebar'
                            and (panes['asm'] or panes['hex']))
            show_stack = (mode in ('bottom-v', 'bottom-h')
                          and (panes['asm'] or panes['hex']))
            center_visible = panes['detail'] or show_stack
            if mode == 'focus':
                cols = ["0", "1fr", "0", "0"]
            else:
                cols = []
                for name, is_visible, fixed_width in [
                    ('chain',   panes['chain'],
                     self._main_cols['chain']),
                    ('center',  center_visible, None),
                    ('sidebar', show_sidebar,
                     self._main_cols['sidebar']),
                    ('ioc',     panes['ioc'],
                     self._main_cols['ioc']),
                ]:
                    if not is_visible:
                        cols.append("0")
                    elif name == 'center' or not center_visible:
                        cols.append("1fr")
                    else:
                        cols.append(str(fixed_width))
            grid.styles.grid_size = "4 1"
            grid.styles.grid_columns = " ".join(cols)
            for wid in ('#chain-pane', '#center-pane',
                        '#sidebar-pane', '#ioc-pane'):
                self._set_display(wid, True)
            try:
                self.query_one('#center-pane').set_class(
                    show_stack, 'stack-on')
            except Exception:
                pass
            self._set_display('#detail-pane', panes['detail'])
            self._set_display('#stack-area', show_stack)
            for sel in self._asm_panels_scroll():
                self._set_display(sel, panes['asm'])
            for sel in self._hex_panels_scroll():
                self._set_display(sel, panes['hex'])
            if show_sidebar:
                grid.add_class('sidebar-on')
            if mode == 'bottom-v':
                grid.add_class('layout-bottom-v')
            elif mode == 'bottom-h':
                grid.add_class('layout-bottom-h')
            addr = self._get_selected_addr()
            if panes['asm']:
                self._render_disasm_for(addr)
            if panes['hex']:
                self._render_hex_sidebar(addr)
            try:
                self.call_after_refresh(self._update_ioc_pane)
            except AttributeError:
                try:
                    self.set_timer(0.05, self._update_ioc_pane)
                except Exception:
                    pass
            except Exception:
                pass
            try:
                if self.focused is None:
                    self.query_one("#chain-tree", Tree).focus()
            except Exception:
                pass
        def _count_visible(self) -> int:
            return sum(1 for v in self._panes_visible.values() if v)
        def _toggle_pane(self, name: str):
            if self._panes_visible[name] and self._count_visible() <= 1:
                self.notify("Can't hide the last visible pane")
                return
            self._panes_visible[name] = not self._panes_visible[name]
            if (self._layout_mode == 'focus'
                    and self._panes_visible[name]):
                self._layout_mode = 'sidebar'
                self.notify(f"{name}: on — layout: sidebar")
            else:
                state = "on" if self._panes_visible[name] else "off"
                self.notify(f"{name}: {state}")
            self._rebuild_layout()
        def action_toggle_chain(self):
            self._toggle_pane('chain')
        def action_toggle_detail(self):
            self._toggle_pane('detail')
        def action_toggle_asm(self):
            self._toggle_pane('asm')
        def action_toggle_hex(self):
            self._toggle_pane('hex')
        def action_toggle_ioc(self):
            self._toggle_pane('ioc')
        def action_close_focused_pane(self):
            name = self._focused_pane_name()
            if not name:
                self.notify("No pane focused")
                return
            self._toggle_pane(name)
        def _focused_pane_name(self) -> Optional[str]:
            _id_to_pane = {
                'chain-tree': 'chain',
                'detail-md': 'detail',
                'ioc-md': 'ioc',
                'sidebar-asm-scroll': 'asm',
                'sidebar-hex-scroll': 'hex',
                'stack-asm-scroll': 'asm',
                'stack-hex-scroll': 'hex',
                # Legacy (inner Static) — defensive
                'sidebar-asm-panel': 'asm',
                'sidebar-hex-panel': 'hex',
                'stack-asm-panel': 'asm',
                'stack-hex-panel': 'hex',
            }
            try:
                focused = self.focused
            except Exception:
                return None
            if focused is None:
                return None
            w = focused
            while w is not None:
                try:
                    wid = w.id or ''
                    if wid in _id_to_pane:
                        return _id_to_pane[wid]
                except Exception:
                    pass
                try:
                    w = w.parent
                except Exception:
                    break
            return None
        def action_cycle_layout(self):
            modes = ['sidebar', 'bottom-v', 'bottom-h', 'focus']
            try:
                idx = modes.index(self._layout_mode)
            except ValueError:
                idx = 0
            self._layout_mode = modes[(idx + 1) % len(modes)]
            self.notify(f"Layout: {self._layout_mode}")
            self._rebuild_layout()
        def _resize_pane(self, delta: int):
            name = self._focused_pane_name()
            if not name:
                self.notify(
                    "No pane focused — press LEFT or RIGHT bracket")
                return
            if name == 'chain':
                self._main_cols['chain'] = max(
                    15, min(60, self._main_cols['chain'] + delta))
            elif name in ('asm', 'hex'):
                if self._layout_mode == 'sidebar':
                    self._main_cols['sidebar'] = max(
                        20, min(90,
                                self._main_cols['sidebar'] + delta))
                else:
                    self._stack_ratio_idx = max(
                        0,
                        min(len(self._stack_ratios) - 1,
                            self._stack_ratio_idx
                            + (1 if delta > 0 else -1)))
                    self._apply_stack_ratio()
            elif name == 'ioc':
                self._main_cols['ioc'] = max(
                    20, min(70, self._main_cols['ioc'] + delta))
            elif name == 'detail':
                self._main_cols['chain'] = max(
                    15, min(60, self._main_cols['chain'] - delta))
            self._rebuild_layout()
        def _apply_stack_ratio(self):
            try:
                stack = self.query_one('#stack-area')
                detail = self.query_one('#detail-pane')
                d, s = self._stack_ratios[self._stack_ratio_idx]
                detail.styles.height = f"{d}fr"
                stack.styles.height = f"{s}fr"
                self.notify(f"detail:stack = {d}:{s}")
            except Exception:
                pass
        def action_resize_shrink(self):
            self._resize_pane(
                -5 if self._layout_mode == 'sidebar' else -1)
        def action_resize_grow(self):
            self._resize_pane(
                +5 if self._layout_mode == 'sidebar' else +1)
        # ----------------------------------------------------------
        # Full hex modal
        # ----------------------------------------------------------
        def action_open_hex(self):
            addr = self._get_selected_addr()
            if not addr:
                self.notify("No function selected")
                return
            self.push_screen(
                HexScreen(self.analyzer, addr, size=512))
        # ----------------------------------------------------------
        # Exports — T14
        # ----------------------------------------------------------
        def _export_dir(self) -> Path:
            if self.analyzer is not None:
                base = Path(getattr(
                    self.analyzer, 'output_dir',
                    self.session.get('output_dir',
                                     './analysis_output')))
            else:
                base = Path(self.session.get(
                    'output_dir', './analysis_output'))
            sha = self.session.get('sha256', '?')
            if sha and sha != '?':
                safe = re.sub(
                    r'[^A-Za-z0-9_.-]', '_',
                    self.session.get('binary_name', 'binary'))
                sub = base / f"{safe}_{sha[:12]}"
                sub.mkdir(parents=True, exist_ok=True)
                return sub
            base.mkdir(parents=True, exist_ok=True)
            return base
        def _safe_name(self) -> str:
            name = self.session.get('binary_name', 'binary')
            return re.sub(r'[^A-Za-z0-9_.-]', '_', name)
        def _has_annotations(self) -> bool:
            if self._sha == '?':
                return False
            try:
                return bool(self._annotations.all_for(self._sha))
            except Exception:
                return False
        def _export_guard(self) -> bool:
            if not self._has_annotations():
                self.notify(
                    "Nothing to export — no annotations yet")
                return False
            return True
        def action_export_txt(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_text(
                    self._sha, self.session['functions'])
                path = (self._export_dir()
                        / f"{self._safe_name()}_annotated.txt")
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path.name}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_c(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_c(
                    self._sha, self.session['functions'])
                path = (self._export_dir()
                        / f"{self._safe_name()}_annotated.c")
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path.name}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_r2(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_r2(self._sha)
                path = (self._export_dir()
                        / f"{self._safe_name()}_annotated.r2")
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path.name}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_ghidra(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_ghidra(self._sha)
                path = (self._export_dir()
                        / f"{self._safe_name()}_annotated_ghidra.py")
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path.name}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        # ----------------------------------------------------------
        # Editor integration
        # ----------------------------------------------------------
        def _resolve_editor(self) -> Optional[str]:
            if self._cli_editor:
                return self._cli_editor
            env = os.environ.get('RPDA_EDITOR')
            if env:
                return env
            cfg_editor = self._rpda_config.get('editor')
            if cfg_editor:
                return cfg_editor
            for var in ('EDITOR', 'VISUAL'):
                val = os.environ.get(var)
                if val:
                    return val
            for candidate in ('a2', 'nano', 'vim', 'vi'):
                found = shutil.which(candidate)
                if found:
                    return found
            return None
        def _resolve_editor_args(self) -> List[str]:
            raw = self._rpda_config.get('editor_args') or []
            if not isinstance(raw, list):
                return []
            return [str(a) for a in raw]
        def _get_selected_addr(self) -> Optional[str]:
            try:
                tree = self.query_one("#chain-tree", Tree)
                node = tree.cursor_node
                if (node and node.data
                        and node.data.get('type') == 'ranking'):
                    return node.data.get('address')
            except Exception:
                pass
            if (self.selected
                    and self.selected.get('type') == 'ranking'):
                return self.selected.get('address')
            return None
        def action_open_in_editor(self):
            addr = self._get_selected_addr()
            try:
                if addr:
                    text = self._annotations.export_c_function(
                        self._sha, addr,
                        self.session['functions'])
                    safe_addr = re.sub(
                        r'[^A-Za-z0-9_.-]', '_', addr)
                    path = (self._export_dir()
                            / f"{self._safe_name()}_{safe_addr}.c")
                else:
                    if not self._export_guard():
                        return
                    text = self._annotations.export_c(
                        self._sha, self.session['functions'])
                    path = (self._export_dir()
                            / f"{self._safe_name()}_annotated.c")
                path.write_text(text, encoding='utf-8')
            except Exception as e:
                self.notify(f"Export failed: {e}")
                return
            self._editor_last_path = path
            self._editor_single_addr = addr
            editor = self._resolve_editor()
            if not editor:
                self.notify(
                    f"File at {path.name} — no editor found")
                return
            extra_args = self._resolve_editor_args()
            cmd = [editor] + extra_args + [str(path)]
            try:
                with self.suspend():
                    rc = subprocess.call(cmd)
                try:
                    import time as _time
                    _time.sleep(0.05)
                    self.refresh(layout=True)
                    self.query_one("#chain-tree", Tree).focus()
                except Exception:
                    pass
                scope = f" ({addr})" if addr else ""
                self.notify(
                    f"Editor closed (rc={rc}){scope}. "
                    f"Press I to reimport.")
            except FileNotFoundError:
                self.notify(f"Editor not found: {editor}")
            except Exception as e:
                self.notify(f"Editor failed: {e}")
        def action_import_from_editor(self):
            import datetime as _dt
            debug_path = Path.home() / '.rpda' / 'import_debug.log'
            debug_path.parent.mkdir(parents=True, exist_ok=True)
            def _log(msg):
                try:
                    with debug_path.open('a', encoding='utf-8') as f:
                        f.write(
                            f"[{_dt.datetime.now().isoformat()}] "
                            f"{msg}\n")
                except Exception:
                    pass
            _log("=" * 60)
            _log("action_import_from_editor CALLED")
            _log(f"  _editor_last_path = {self._editor_last_path!r}")
            _log(
                f"  _editor_single_addr = "
                f"{self._editor_single_addr!r}")
            _log(f"  _sha = {self._sha!r}")
            _log(f"  selected = {self.selected!r}")
            path = None
            if (self._editor_asm_last_path
                    and Path(self._editor_asm_last_path).exists()
                    and self._editor_asm_addr):
                suffix = (self._editor_asm_last_path.suffix.lower())
                if suffix == '.asm':
                    try:
                        n = self._annotations.import_asm(
                            self._sha, self._editor_asm_addr,
                            self._editor_asm_last_path)
                        self.notify(
                            f"Reimported {n} asm comment(s) from "
                            f"{self._editor_asm_last_path.name}")
                        if self._panes_visible.get('asm'):
                            self._last_disasm_addr = None
                            self._render_disasm_for(
                                self._editor_asm_addr)
                        return
                    except Exception as e:
                        self.notify(f"ASM import failed: {e}")
                        return
            source = None
            try:
                if (self._editor_last_path
                        and Path(self._editor_last_path).exists()):
                    path = Path(self._editor_last_path)
                    source = "editor_last_path"
            except Exception as e:
                _log(f"  check editor_last_path failed: {e}")
            if not path:
                try:
                    full = (self._export_dir()
                            / f"{self._safe_name()}_annotated.c")
                    _log(f"  fallback1: {full} "
                         f"exists={full.exists()}")
                    if full.exists():
                        path = full
                        source = "full_export"
                except Exception as e:
                    _log(f"  fallback1 failed: {e}")
            if not path:
                try:
                    export_dir = self._export_dir()
                    _log(f"  fallback2: glob in {export_dir}")
                    c_files = sorted(
                        export_dir.glob(
                            f"{self._safe_name()}_*.c"),
                        key=lambda p: p.stat().st_mtime,
                        reverse=True,
                    )
                    _log(f"  glob found {len(c_files)}: "
                         f"{[p.name for p in c_files[:5]]}")
                    if c_files:
                        path = c_files[0]
                        source = "glob"
                        self._editor_last_path = path
                        if not self._editor_single_addr:
                            parts = path.stem.split('_')
                            if len(parts) >= 2:
                                cand = parts[-1]
                                if cand.startswith('0x'):
                                    self._editor_single_addr = cand
                except Exception as e:
                    _log(f"  fallback2 failed: {e}")
            _log(f"  chosen path = {path!r} (source={source})")
            if not path:
                _log("  ABORT: no .c file found")
                self.notify("No .c file to import — press O first")
                return
            target_addr = self._editor_single_addr
            if (not target_addr and self.selected
                    and self.selected.get('type') == 'ranking'):
                target_addr = self.selected.get('address')
            _log(f"  target_addr = {target_addr!r}")
            _log(f"  file size = {path.stat().st_size} bytes")
            try:
                _log(
                    f"  first 200 chars: "
                    f"{path.read_text(encoding='utf-8', errors='ignore')[:200]!r}")
            except Exception as e:
                _log(f"  preview failed: {e}")
            try:
                _log("  calling import_c...")
                n = self._annotations.import_c(
                    self._sha, path, self.session['functions'])
                _log(f"  import_c returned n={n}")
            except Exception as e:
                _log(
                    f"  EXCEPTION in import_c: "
                    f"{type(e).__name__}: {e}")
                import traceback
                _log(traceback.format_exc())
                self.notify(f"Import failed: {e}")
                return
            self.notify(
                f"Reimported {n} function(s) from {path.name}")
            _log(f"  notify: Reimported {n} from {path.name}")
            self._refresh_tree()
            if target_addr:
                for item in self.session['ranking']:
                    if item.get('address') == target_addr:
                        self.selected = {
                            'type': 'ranking',
                            'function': item['function'],
                            'address': target_addr,
                            'score': item['score'],
                            'reasons': item.get('reasons', []),
                        }
                        self._show_ranking(self.selected)
                        _log(f"  jumped to {target_addr}")
                        return
            if self.session['ranking']:
                item = self.session['ranking'][0]
                self.selected = {
                    'type': 'ranking',
                    'function': item['function'],
                    'address': item['address'],
                    'score': item['score'],
                    'reasons': item.get('reasons', []),
                }
                self._show_ranking(self.selected)
                _log(
                    f"  jumped to first ranking item "
                    f"{item['address']}")
        def action_open_sidebar_in_editor(self):
            addr = self._get_selected_addr()
            if not addr:
                self.notify("No function selected")
                return
            if self._panes_visible.get('asm'):
                mode = 'asm'
            elif self._panes_visible.get('hex'):
                mode = 'hex'
            else:
                self.notify(
                    "ASM/HEX panel is off — press 3 or 4 first")
                return
            safe_name = self._safe_name()
            safe_addr = re.sub(r'[^A-Za-z0-9_.-]', '_', addr)
            if mode == 'asm':
                if self.analyzer is None:
                    self.notify(
                        "ASM export requires live analyzer")
                    return
                try:
                    ops = self.analyzer._get_disasm_ops(addr)
                except Exception as e:
                    self.notify(f"Disasm failed: {e}")
                    return
                if not ops:
                    self.notify("(no disasm to export)")
                    return
                asm_comments = (
                    self._annotations.get_asm_comments(
                        self._sha, addr)
                    if self._sha != '?' else {})
                entry = (
                    self._annotations.all_for(
                        self._sha).get(addr, {})
                    if self._sha != '?' else {})
                fname = entry.get('name') or addr
                lines = [
                    f"; rpda disassembly for {addr}",
                    f"; Function: {fname}",
                    f"; SHA256: {self._sha}",
                    "; Lines ending in `; [rpda] <text>` will be "
                    "reimported",
                    "",
                ]
                for op in ops:
                    a = op.get('addr', 0)
                    try:
                        a_int = (int(a)
                                 if not isinstance(a, str)
                                 else int(a, 0))
                        addr_s = f"0x{a_int:x}"
                    except Exception:
                        addr_s = str(a)
                    b = (op.get('bytes', '') or '')[:24]
                    d = (op.get('disasm', '') or '')
                    line = f"{addr_s:<14} {b:<24} {d}"
                    cmt = asm_comments.get(addr_s)
                    if cmt:
                        line += f"  ; [rpda] {cmt}"
                    lines.append(line)
                path = (self._export_dir()
                        / f"{safe_name}_{safe_addr}.asm")
                path.write_text(
                    '\n'.join(lines) + '\n', encoding='utf-8')
                self._editor_asm_last_path = path
                self._editor_asm_addr = addr
            else:
                if self.analyzer is None:
                    self.notify(
                        "HEX export requires live analyzer")
                    return
                try:
                    addr_int = (int(addr, 16)
                                if addr.lower().startswith('0x')
                                else int(addr, 16))
                except (ValueError, TypeError):
                    self.notify(f"Invalid address: {addr}")
                    return
                try:
                    data = self.analyzer._read_bytes_at(
                        addr_int, 512, cap=512)
                except Exception as e:
                    self.notify(f"Read failed: {e}")
                    return
                if not data:
                    self.notify("(no data)")
                    return
                lines = [
                    f"; rpda hexdump for {addr}",
                    f"; SHA256: {self._sha}",
                    "",
                ]
                for i in range(0, len(data), 16):
                    chunk = data[i:i+16]
                    hex_part = ' '.join(
                        f'{b:02x}' for b in chunk)
                    ascii_part = ''.join(
                        chr(b) if 32 <= b < 127 else '.'
                        for b in chunk)
                    lines.append(
                        f"{addr_int + i:08x}  "
                        f"{hex_part.ljust(48)} |{ascii_part}|")
                path = (self._export_dir()
                        / f"{safe_name}_{safe_addr}.hex")
                path.write_text(
                    '\n'.join(lines) + '\n', encoding='utf-8')
                self._editor_asm_last_path = path
                self._editor_asm_addr = addr
            editor = self._resolve_editor()
            if not editor:
                self.notify(
                    f"File at {path.name} — no editor found")
                return
            cmd = ([editor] + self._resolve_editor_args()
                   + [str(path)])
            try:
                with self.suspend():
                    rc = subprocess.call(cmd)
                try:
                    import time as _time
                    _time.sleep(0.05)
                    self.refresh(layout=True)
                    self.query_one("#chain-tree", Tree).focus()
                except Exception:
                    pass
                self.notify(
                    f"Editor closed (rc={rc}) on {path.name}. "
                    f"Press I to reimport.")
            except FileNotFoundError:
                self.notify(f"Editor not found: {editor}")
            except Exception as e:
                self.notify(f"Editor failed: {e}")
        def action_open_scratch_editor(self):
            """Open an empty scratch file in the external editor."""
            scratch = (self._export_dir()
                       / f"{self._safe_name()}_scratch.txt")
            if not scratch.exists():
                scratch.write_text(
                    f"; rpda scratch — "
                    f"{self.session.get('binary_name','?')}\n"
                    f"; SHA256: {self._sha}\n"
                    f"; Saved at: {scratch}\n"
                    f"\n", encoding='utf-8')
            editor = self._resolve_editor()
            if not editor:
                self.notify(
                    f"File at {scratch.name} — no editor found")
                return
            cmd = ([editor] + self._resolve_editor_args()
                   + [str(scratch)])
            try:
                with self.suspend():
                    rc = subprocess.call(cmd)
                try:
                    import time as _time
                    _time.sleep(0.05)
                    self.refresh(layout=True)
                    self.query_one("#chain-tree", Tree).focus()
                except Exception:
                    pass
                self.notify(
                    f"Editor closed (rc={rc}) on {scratch.name}")
            except FileNotFoundError:
                self.notify(f"Editor not found: {editor}")
            except Exception as e:
                self.notify(f"Editor failed: {e}")
# ----------------------------------------------------------------------
# Public entrypoint
# ----------------------------------------------------------------------
def run_tui(analysis_results: Dict, analyzer=None,
            editor: Optional[str] = None,
            mode: str = 'auto',
            restore_workspaces: bool = True) -> int:
    """Run the TUI. Returns 0 on success, 1 on failure.
    If restore_workspaces is True and ~/.rpda/workspaces.json has a saved
    session whose active binary matches this binary's SHA, the previous
    workspace list is restored as additional cold workspaces.
    """
    if not _TEXTUAL_OK:
        print("Error: textual not installed.")
        print("Install with:  pip install textual")
        return 1
    try:
        session = _prepare_session(analysis_results, analyzer)
        session['mode'] = mode
        workspace_snapshot: Optional[Dict] = None
        if restore_workspaces:
            try:
                saved = _load_workspaces_file()
                saved_ws = saved.get('workspaces') or []
                current_sha = session.get('sha256', '')
                for w in saved_ws:
                    if (isinstance(w, dict)
                            and w.get('sha') == current_sha):
                        workspace_snapshot = {
                            'active_idx': saved.get('active_idx', 0),
                            'saved_workspaces': saved_ws,
                        }
                        break
            except Exception:
                workspace_snapshot = None
        app = RpdaApp(
            session, analysis_results, analyzer,
            workspace_snapshot=workspace_snapshot,
        )
        if editor:
            app._cli_editor = editor
        app.run()
        return 0
    except Exception as e:
        print(f"TUI failed: {e}")
        import traceback
        traceback.print_exc()
        return 1

