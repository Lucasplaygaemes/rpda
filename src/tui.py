"""Interactive TUI for rpda analysis results.
Fixes in this version:
  - FocusableMarkdown (subclass) — Markdown não aceita can_focus no ctor
  - VerticalScroll com can_focus=True — pane navigation funciona
  - HelpScreen com can_focus=True + self.focus() — q/Esc FECHAM o modal
  - top-bar com margin:0 — sem linha vazia
  - Reopen robusto — fallback de ranking se artifacts faltarem
  - Line comments, var renames, tag, exports (txt/c/r2/ghidra)
"""
import json
import re
from pathlib import Path
from typing import Dict, List, Optional
try:
    from textual.app import App, ComposeResult
    from textual.containers import Container, Horizontal, Vertical, VerticalScroll
    from textual.widgets import Footer, Input, Markdown, Static, Tree
    from textual.binding import Binding
    from textual.screen import ModalScreen
    _TEXTUAL_OK = True
except ImportError:
    _TEXTUAL_OK = False
from .annotations import AnnotationStore, apply_var_renames
def is_available() -> bool:
    return _TEXTUAL_OK
# ----------------------------------------------------------------------
# Session preparation
# ----------------------------------------------------------------------
def _prepare_session(analysis_results: Dict, analyzer=None) -> Dict:
    threat = analysis_results.get('threat_analysis') or {}
    chain = analysis_results.get('attack_chain') or {}
    profile = analysis_results.get('profile') or {}
    re_ctx = analysis_results.get('re_context') or {}
    ranked: List[Dict] = []
    if analyzer is not None:
        try:
            from .ranking import compute_interest_scores
            ranked = compute_interest_scores(analysis_results, analyzer)
        except Exception:
            ranked = []
    if not ranked:
        ranked = _rank_from_json(analysis_results)
    strings = analysis_results.get('interesting_strings') or []
    functions = _normalize_functions(analysis_results.get('functions') or [])
    call_graph = {}
    if analyzer is not None:
        call_graph = getattr(analyzer, '_call_graph', {}) or {}
    output_dir = str(getattr(analyzer, 'output_dir', './analysis_output')) \
        if analyzer else './analysis_output'
    return {
        'binary_name': (analysis_results.get('binary_info') or {}).get('name', '?'),
        'binary_path': (analysis_results.get('binary_info') or {}).get('path', '?'),
        'output_dir': output_dir,
        'sha256': ((re_ctx.get('hashes') or {}).get('sha256') or '?'),
        'verdict': threat.get('verdict', 'UNKNOWN'),
        'score': threat.get('score', 0.0),
        'evidence': threat.get('evidence_support', 0),
        'language': profile.get('language', '?'),
        'framework': profile.get('framework') or '-',
        'chain': chain,
        'ranking': ranked,
        'strings': strings,
        'functions': functions,
        'iocs': threat.get('iocs') or {},
        'mitre': threat.get('mitre_techniques') or [],
        'reasons': threat.get('reasons') or [],
        'call_graph': call_graph,
    }
def _normalize_functions(functions: List) -> List[Dict]:
    out = []
    for fn in functions:
        if isinstance(fn, dict):
            out.append(fn)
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
# Textual widgets
# ======================================================================
if _TEXTUAL_OK:
    class FocusableMarkdown(Markdown):
        """Markdown que pode receber foco (para pane navigation)."""
        can_focus = True
    # ------------------------------------------------------------------
    class HelpScreen(ModalScreen):
        can_focus = True
        BINDINGS = [
            Binding('escape', 'dismiss', 'Close'),
            Binding('q', 'dismiss', 'Close'),
            Binding('f1', 'dismiss', 'Close'),
            Binding('ctrl+q', 'quit_app', 'Quit App'),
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
                        "- `[` / `]` — prev/next pane\n"
                        "- `Alt+←` / `Alt+→` — prev/next pane (backup)\n"
                        "- `Tab` / `Shift+Tab` — cycle focus\n\n"
                        "**Layout**\n"
                        "- `w` — cycle layout\n"
                        "- `Ctrl+L` — same as `w` (backup)\n\n"
                        "**Navigation**\n"
                        "- `Alt+H` / `Alt+L` — back/forward in history\n"
                        "- `Ctrl+G` — go to address\n"
                        "- `Enter` — open selected\n\n"
                        "**Annotations** (saved to `~/.rpda/annotations.json`)\n"
                        "- `Ctrl+K` — function comment\n"
                        "- `Ctrl+Shift+K` — line comment: `<line>: <text>`\n"
                        "- `Ctrl+N` — rename function\n"
                        "- `Ctrl+Shift+N` — rename variable: `<old> <new>`\n"
                        "- `t` — cycle tag\n\n"
                        "**Actions**\n"
                        "- `y` — yank pseudocode\n"
                        "- `x` — xrefs\n"
                        "- `g` — copy `goto <addr>` (Ghidra)\n"
                        "- `d` — diff vs. saved\n"
                        "- `/` — search\n\n"
                        "**Export**\n"
                        "- `Ctrl+S` — `<name>_annotated.txt`\n"
                        "- `Ctrl+Shift+S` — `<name>_annotated.c`\n"
                        "- `Ctrl+E` — `<name>_annotated.r2`\n"
                        "- `Ctrl+Shift+E` — `<name>_annotated_ghidra.py`\n\n"
                        "**Close this help**: `Esc` / `q` / `F1`\n\n"
                        "**Quit app**: `Ctrl+Q`\n"
                    ),
                    id="help-scroll",
                ),
                Static("[dim]Press Esc / q / F1 to close[/dim]"),
                id="help-box",
            )
        def on_mount(self):
            self.focus()
        def action_quit_app(self):
            self.app.exit()
        def key_escape(self):
            self.dismiss()
        def key_q(self):
            self.dismiss()
        def key_f1(self):
            self.dismiss()
    # ------------------------------------------------------------------
    class PromptScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'dismiss', 'Cancel')]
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
                     current: str = "", on_submit=None):
            super().__init__()
            self._title = title
            self._placeholder = placeholder
            self._current = current
            self._on_submit = on_submit
        def compose(self) -> ComposeResult:
            yield Vertical(
                Static(f"[b]{self._title}[/b]", id="prompt-title"),
                Input(value=self._current, placeholder=self._placeholder,
                      id="prompt-input"),
                Static("[dim]Enter to save, Esc to cancel[/dim]"),
                id="prompt-box",
            )
        def on_mount(self):
            self.query_one("#prompt-input", Input).focus()
        def key_escape(self):
            self.dismiss()
        def on_input_submitted(self, event: Input.Submitted):
            if self._on_submit:
                try:
                    self._on_submit(event.value)
                except Exception as e:
                    self.app.notify(f"Error: {e}")
            self.dismiss()
    # ------------------------------------------------------------------
    class SearchScreen(ModalScreen):
        can_focus = True
        BINDINGS = [Binding('escape', 'dismiss', 'Close')]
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
                    Static("", id="search-results-content"),
                    id="search-results",
                ),
                id="search-box",
            )
        def on_mount(self):
            self.query_one("#search-input", Input).focus()
        def key_escape(self):
            self.dismiss()
        def on_input_submitted(self, event: Input.Submitted):
            q = (event.value or '').strip().lower()
            if not q:
                return
            results = []
            for s in self.session['strings']:
                if q in (s.get('string', '') or '').lower():
                    results.append(f"[{s.get('kind', '?'):12s}] "
                                   f"{s.get('vaddr', '?'):>10s}  "
                                   f"{s.get('string', '')[:80]}")
            for fn in self.session['functions']:
                if q in (fn.get('name', '') or '').lower():
                    results.append(f"[function  ] "
                                   f"{fn.get('address', '?'):>10s}  "
                                   f"{fn.get('name', '')[:80]}")
            for kind, items in self.session['iocs'].items():
                if not isinstance(items, list):
                    continue
                for it in items:
                    v = it.get('value', '') if isinstance(it, dict) else str(it)
                    if q in v.lower():
                        results.append(f"[{kind:10s}] {v[:100]}")
            body = "\n".join(results[:200]) or "[dim]No matches[/dim]"
            self.query_one("#search-results-content", Static).update(body)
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
            grid-size: 3 1;
            grid-columns: 35 1fr 40;
        }
        #chain-pane, #detail-pane, #ioc-pane {
            border: round $primary;
            height: 1fr;
            padding: 0 1;
        }
        #detail-pane:focus-within,
        #ioc-pane:focus-within {
            border: round $accent;
        }
        .pane-title {
            background: $primary;
            color: $text;
            text-style: bold;
            padding: 0 1;
        }
        Tree {
            background: $surface;
        }
        Footer {
            background: $panel;
        }
        Screen.layout-2col #main-grid {
            grid-columns: 35 1fr 0;
        }
        Screen.layout-2col #ioc-pane {
            display: none;
        }
        Screen.layout-focus-detail #main-grid {
            grid-columns: 0 1fr 0;
        }
        Screen.layout-focus-detail #chain-pane,
        Screen.layout-focus-detail #ioc-pane {
            display: none;
        }
        Screen.layout-focus-chain #main-grid {
            grid-columns: 1fr 0 0;
        }
        Screen.layout-focus-chain #detail-pane,
        Screen.layout-focus-chain #ioc-pane {
            display: none;
        }
        """
        BINDINGS = [
            Binding('ctrl+q', 'quit', 'Quit'),
            Binding('q', 'quit', 'Quit'),
            Binding('?', 'help', 'Help'),
            Binding('f1', 'help', 'Help'),
            Binding('/', 'search', 'Search'),
            Binding('g', 'ghidra_goto', 'Ghidra'),
            Binding('c', 'copy_details', 'Copy'),
            Binding('d', 'diff', 'Diff'),
            # Pane nav
            Binding('[', 'pane_prev', '< Pane', priority=True),
            Binding(']', 'pane_next', 'Pane >', priority=True),
            Binding('alt+left', 'pane_prev', '< Pane', priority=True),
            Binding('alt+right', 'pane_next', 'Pane >', priority=True),
            # Layout
            Binding('w', 'cycle_layout', 'Layout', priority=True),
            Binding('ctrl+l', 'cycle_layout', 'Layout', priority=True),
            # Annotations
            Binding('ctrl+k', 'add_comment', 'Comment', priority=True),
            Binding('ctrl+shift+k', 'add_line_comment', 'Line', priority=True),
            Binding('ctrl+n', 'rename_function', 'Rename', priority=True),
            Binding('ctrl+shift+n', 'rename_var', 'Var', priority=True),
            Binding('t', 'cycle_tag', 'Tag'),
            # Navigation
            Binding('ctrl+g', 'goto_address', 'GoTo', priority=True),
            Binding('alt+h', 'history_back', '< Back', priority=True),
            Binding('alt+l', 'history_forward', 'Fwd >', priority=True),
            # Actions
            Binding('y', 'yank_pseudocode', 'Yank'),
            Binding('x', 'show_xrefs', 'Xrefs'),
            # Export
            Binding('ctrl+s', 'export_txt', 'Export txt', priority=True),
            Binding('ctrl+shift+s', 'export_c', 'Export c', priority=True),
            Binding('ctrl+e', 'export_r2', 'Export r2', priority=True),
            Binding('ctrl+shift+e', 'export_ghidra', 'Export Ghidra', priority=True),
        ]
        _PANE_ORDER = ['#chain-tree', '#detail-md', '#ioc-md']
        _LAYOUTS = ['layout-3col', 'layout-2col',
                    'layout-focus-detail', 'layout-focus-chain']
        _TAG_CYCLE = [None, 'analyzed', 'safe', 'suspect', 'malicious']
        def __init__(self, session: Dict, raw_results: Dict, analyzer=None):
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
        # ----------------------------------------------------------
        # Compose
        # ----------------------------------------------------------
        def compose(self) -> ComposeResult:
            s = self.session
            if 'MALWARE' in s['verdict'] or 'INFECTED' in s['verdict']:
                color = 'red'
            elif 'SUSPICIOUS' in s['verdict'] or 'PACKED' in s['verdict']:
                color = 'yellow'
            else:
                color = 'green'
            yield Static(
                f"[b]{s['binary_name']}[/b]  |  "
                f"[{color}]{s['verdict']}[/] "
                f"(score {s['score']:.1f}, evidence={s['evidence']})  |  "
                f"lang={s['language']} fw={s['framework']}  |  "
                f"sha256={s['sha256'][:16]}...",
                id="top-bar",
            )
            with Container(id="main-grid"):
                with Vertical(id="chain-pane"):
                    yield Static("[b]CHAIN / RANK[/b]", classes="pane-title")
                    yield Tree("Root", id="chain-tree")
                with VerticalScroll(id="detail-pane"):
                    yield Static("[b]DETAIL[/b]", classes="pane-title")
                    yield FocusableMarkdown("", id="detail-md")
                with VerticalScroll(id="ioc-pane"):
                    yield Static("[b]IOCs / MITRE[/b]", classes="pane-title")
                    yield FocusableMarkdown("", id="ioc-md")
            yield Footer()
        def on_mount(self):
            self.add_class('layout-3col')
            tree = self.query_one("#chain-tree", Tree)
            self._build_tree(tree)
            self._update_ioc_pane()
            self._update_detail_default()
            tree.focus()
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
            tree.clear()
            tree.show_root = False
            chain = self.session['chain'] or {}
            if chain.get('phases'):
                chain_node = tree.root.add("ATTACK CHAIN", expand=True)
                for phase in chain['phases']:
                    label = f"{phase['label']} ({len(phase['steps'])})"
                    phase_node = chain_node.add(label, expand=False)
                    for step in phase['steps']:
                        detail = step.get('detail', '?')
                        conf = step.get('confidence', '?')
                        phase_node.add_leaf(
                            f"[{conf}] {detail[:60]}",
                            data={'type': 'chain_step',
                                  'detail': detail,
                                  'confidence': conf,
                                  'phase': phase['phase']})
            ranking = self.session['ranking']
            if ranking:
                rank_node = tree.root.add("START HERE", expand=True)
                for i, item in enumerate(ranking[:15], 1):
                    addr = item.get('address', '')
                    display = self._display_name(addr, item['function'])
                    tag_pfx = self._tag_prefix(addr)
                    label = (f"{i:2d}. [{item['score']:5.1f}] "
                             f"{tag_pfx}{display[:40]}")
                    rank_node.add_leaf(
                        label,
                        data={'type': 'ranking',
                              'function': item['function'],
                              'address': addr,
                              'score': item['score'],
                              'reasons': item.get('reasons', [])})
            else:
                tree.root.add_leaf(
                    "[dim]No ranking available — no artifacts[/dim]")
        def _refresh_tree(self):
            tree = self.query_one("#chain-tree", Tree)
            self._build_tree(tree)
            tree.focus()
        def on_tree_node_selected(self, event: Tree.NodeSelected):
            data = event.node.data
            if not data:
                return
            self._push_history(data)
            self.selected = data
            if data['type'] == 'ranking':
                self._show_ranking(data)
            elif data['type'] == 'chain_step':
                self._show_chain_step(data)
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
            md.append(f"**Score**: {data['score']}")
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
                code = fn.get('code_lines') or []
                decompiler = fn.get('decompiler_used', '?')
                lc = (self._annotations.get_line_comments(self._sha, addr)
                      if self._sha != '?' else {})
                vr = (self._annotations.get_var_renames(self._sha, addr)
                      if self._sha != '?' else {})
                rendered = apply_var_renames(code[:100], vr)
                lines = []
                for i, line in enumerate(rendered, start=1):
                    cmt = lc.get(str(i))
                    if cmt:
                        line = line + f"  // [rpda] {cmt}"
                    lines.append(line)
                md.append(f"\n**Pseudocode** ({decompiler}, {len(code)} lines):")
                md.append("```c")
                md.extend(lines)
                if len(code) > 100:
                    md.append(f"// ... ({len(code) - 100} more lines)")
                md.append("```")
            md.append("\n[dim]ctrl+k=comment | ctrl+shift+k=line | "
                      "ctrl+n=rename | ctrl+shift+n=var | t=tag | y=yank | x=xrefs[/dim]")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        def _show_chain_step(self, data: Dict):
            md = [
                f"### Phase: {data.get('phase', '?')}",
                f"**Detail**: {data['detail']}",
                f"**Confidence**: {data['confidence']}",
            ]
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        def _update_detail_default(self):
            md = [f"### {self.session['binary_name']}"]
            md.append(f"**Path**: `{self.session['binary_path']}`")
            md.append(f"**SHA256**: `{self.session['sha256']}`")
            md.append(f"\n**Verdict**: {self.session['verdict']} "
                      f"(score {self.session['score']:.1f})")
            if self.session.get('reasons'):
                md.append("\n**Top signals**:")
                for r in self.session['reasons'][:5]:
                    md.append(f"- {r}")
            md.append("\n[dim]Select an item from the tree.[/dim]")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        def _update_ioc_pane(self):
            md = []
            iocs = self.session['iocs']
            total = 0
            for kind, items in iocs.items():
                if not isinstance(items, list) or not items:
                    continue
                total += len(items)
                md.append(f"**{kind.capitalize()}** ({len(items)}):")
                for it in items[:5]:
                    v = it.get('value', '?') if isinstance(it, dict) else str(it)
                    md.append(f"- `{v[:80]}`")
            if total == 0:
                md.append("[dim]No IOCs.[/dim]")
            if self.session['mitre']:
                md.append("\n**MITRE ATT&CK**:")
                for m in self.session['mitre']:
                    md.append(f"- `{m}`")
            self.query_one("#ioc-md", Markdown).update("\n".join(md))
        def _find_function(self, addr: str) -> Optional[Dict]:
            for fn in self.session['functions']:
                if fn.get('address') == addr:
                    return fn
            return None
        # ----------------------------------------------------------
        # Pane navigation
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
        # Layout cycle
        # ----------------------------------------------------------
        def action_cycle_layout(self):
            for l in self._LAYOUTS:
                self.remove_class(l)
            self._layout_idx = (self._layout_idx + 1) % len(self._LAYOUTS)
            new_layout = self._LAYOUTS[self._layout_idx]
            self.add_class(new_layout)
            self.notify(f"Layout: {new_layout.replace('layout-', '')}")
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
        # ----------------------------------------------------------
        # Actions
        # ----------------------------------------------------------
        def action_help(self):
            self.push_screen(HelpScreen())
        def action_search(self):
            self.push_screen(SearchScreen(self.session))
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
                        md.append(f"- [{v.get('severity', 0):.1f}] "
                                  f"{v.get('type', '?')} — {v.get('function', '?')}")
                if delta['fixed']:
                    md.append("\n**Fixed**:")
                    for v in delta['fixed'][:10]:
                        md.append(f"- [{v.get('severity', 0):.1f}] "
                                  f"{v.get('type', '?')} — {v.get('function', '?')}")
                self.query_one("#detail-md", Markdown).update("\n".join(md))
            except Exception as e:
                self.notify(f"Diff failed: {e}")
        # ----------------------------------------------------------
        # Annotations
        # ----------------------------------------------------------
        def _require_selection(self) -> Optional[str]:
            if not self.selected or self._sha == '?':
                self.notify("Nothing selected / no SHA256")
                return None
            addr = self.selected.get('address') or ''
            if not addr:
                self.notify("Selection has no address")
                return None
            return addr
        def action_add_comment(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_comment(self._sha, addr) or ''
            def save(text):
                self._annotations.set_comment(self._sha, addr, text)
                self.notify(f"Comment saved for {addr}")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(PromptScreen(
                f"Comment for {addr}", "note...", current, save))
        def action_rename_function(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_name(self._sha, addr) or ''
            def save(text):
                self._annotations.set_name(self._sha, addr, text)
                self.notify(f"Renamed {addr} -> {text or '(cleared)'}")
                self._refresh_tree()
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(PromptScreen(
                f"Rename {addr}", "new_name", current, save))
        def action_cycle_tag(self):
            addr = self._require_selection()
            if not addr:
                return
            current = self._annotations.get_tag(self._sha, addr)
            try:
                idx = self._TAG_CYCLE.index(current)
            except ValueError:
                idx = 0
            next_tag = self._TAG_CYCLE[(idx + 1) % len(self._TAG_CYCLE)]
            self._annotations.set_tag(self._sha, addr, next_tag or '')
            self.notify(f"Tag: {next_tag or '(cleared)'}")
            self._refresh_tree()
            if self.selected.get('type') == 'ranking':
                self._show_ranking(self.selected)
        def action_add_line_comment(self):
            addr = self._require_selection()
            if not addr:
                return
            def save(text):
                text = (text or '').strip()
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
            self.push_screen(PromptScreen(
                f"Line comment for {addr} — <line>: <text>",
                "5: decrypt loop", "", save))
        def action_rename_var(self):
            addr = self._require_selection()
            if not addr:
                return
            def save(text):
                text = (text or '').strip()
                if not text:
                    return
                parts = text.split(None, 1)
                if len(parts) < 2:
                    self.notify("Format: <old_var> <new_var>")
                    return
                old, new = parts[0], parts[1].strip()
                self._annotations.set_var_rename(self._sha, addr, old, new)
                self.notify(f"Renamed var {old} -> {new}")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(PromptScreen(
                f"Var rename for {addr} — <old> <new>",
                "arg_0 buffer", "", save))
        # ----------------------------------------------------------
        # Go to
        # ----------------------------------------------------------
        def action_goto_address(self):
            def go(text):
                text = (text or '').strip()
                if not text:
                    return
                try:
                    if text.lower().startswith('0x'):
                        target = hex(int(text, 16))
                    else:
                        target = hex(int(text, 16))
                except ValueError:
                    self.notify(f"Invalid address: {text}")
                    return
                fn = self._find_function(target)
                if fn:
                    data = {
                        'type': 'ranking',
                        'function': fn.get('name', '?'),
                        'address': target,
                        'score': 0,
                        'reasons': ['(jumped by address)'],
                    }
                    self._push_history(data)
                    self.selected = data
                    self._show_ranking(data)
                    self.notify(f"Jumped to {fn.get('name', '?')} @ {target}")
                else:
                    self.notify(f"No function at {target}")
            self.push_screen(PromptScreen(
                "Go to address", "0x1800011a4", "", go))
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
                name = self._display_name(c, fn.get('name', c) if fn else c)
                md.append(f"- `{c}`  {name}")
            md.append(f"\n**Callees ({len(callees)})**:")
            if not callees:
                md.append("*(none — likely a leaf function)*")
            for c in callees[:15]:
                fn = self._find_function(c)
                name = self._display_name(c, fn.get('name', c) if fn else c)
                md.append(f"- `{c}`  {name}")
            self.query_one("#detail-md", Markdown).update("\n".join(md))
        # ----------------------------------------------------------
        # Exports
        # ----------------------------------------------------------
        def _export_dir(self) -> Path:
            out = Path(self.session.get('output_dir', './analysis_output'))
            out.mkdir(parents=True, exist_ok=True)
            return out
        def _safe_name(self) -> str:
            name = self.session.get('binary_name', 'binary')
            return re.sub(r'[^A-Za-z0-9_.-]', '_', name)
        def action_export_txt(self):
            try:
                text = self._annotations.export_text(
                    self._sha, self.session['functions'])
                path = self._export_dir() / f"{self._safe_name()}_annotated.txt"
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_c(self):
            try:
                text = self._annotations.export_c(
                    self._sha, self.session['functions'])
                path = self._export_dir() / f"{self._safe_name()}_annotated.c"
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_r2(self):
            try:
                text = self._annotations.export_r2(self._sha)
                path = self._export_dir() / f"{self._safe_name()}_annotated.r2"
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_ghidra(self):
            try:
                text = self._annotations.export_ghidra(self._sha)
                path = (self._export_dir()
                        / f"{self._safe_name()}_annotated_ghidra.py")
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
# ----------------------------------------------------------------------
# Public entrypoint
# ----------------------------------------------------------------------
def run_tui(analysis_results: Dict, analyzer=None) -> int:
    if not _TEXTUAL_OK:
        print("Error: textual not installed.")
        print("Install with:  pip install textual")
        return 1
    session = _prepare_session(analysis_results, analyzer)
    app = RpdaApp(session, analysis_results, analyzer)
    app.run()
    return 0

