"""Interactive TUI for rpda analysis results.
Fixes aplicados (T1-T14 + editor integration):
  - T1: query_one em modal → push_screen com callback (dismiss(value))
  - T2: Ctrl+Shift+X → letras simples (K, L, N, V, G, H, J, S, X, R, E)
  - T3: cursor_node.data lido no action time
  - T4: CSS App.<layout> + add_class em App
  - T5: escape() em strings de binário
  - T6: itálico markdown em vez de [dim]
  - T7: números de linha visíveis no pseudocode
  - T9: check_action desabilita bindings no modal
  - T10: BINDINGS apenas
  - T12: _PANE_ORDER = widgets focáveis, walk-up de focus
  - T14: _export_dir() monta subdiretório <name>_<sha12>/
  - T16: xrefs avisa quando call_graph indisponível
  - Editor: O/I integração com a2/$EDITOR + lowercase aliases
  - Import: dedent de action_import_from_editor (era nested — bug)
  - Suspend: refresh + refocus após suspend() para restaurar keypress
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional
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
# Session prep
# ----------------------------------------------------------------------
def _prepare_session(analysis_results: Dict, analyzer=None) -> Dict:
    threat = analysis_results.get('threat_analysis') or {}
    chain = analysis_results.get('attack_chain') or {}
    profile = analysis_results.get('profile') or {}
    re_ctx = analysis_results.get('re_context') or {}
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
    functions = _normalize_functions(raw_functions)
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
# Widgets & Modals
# ======================================================================
if _TEXTUAL_OK:
    class FocusableMarkdown(Markdown):
        """Markdown que pode receber foco."""
        can_focus = True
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
                        "- `[` / `]` — prev/next pane\n"
                        "- `Tab` / `Shift+Tab` — cycle focus\n\n"
                        "**Layout**\n"
                        "- `w` — cycle layout (3col → 2col → focus-detail → focus-chain)\n\n"
                        "**Navigation**\n"
                        "- `H` / `J` — back/forward in history\n"
                        "- `G` — go to address\n"
                        "- `Enter` — open selected\n\n"
                        "**Annotations** (saved to `~/.rpda/annotations.json`)\n"
                        "- `K` — function comment\n"
                        "- `L` — line comment (format: `<line>: <text>`)\n"
                        "- `N` — rename function\n"
                        "- `V` — rename variable (format: `<old> <new>`)\n"
                        "- `t` — cycle tag\n\n"
                        "**Actions**\n"
                        "- `y` — yank pseudocode\n"
                        "- `x` — xrefs\n"
                        "- `g` — copy `goto <addr>`\n"
                        "- `c` — copy details\n"
                        "- `d` — diff vs. saved\n"
                        "- `/` — search\n\n"
                        "**Export & Editor**\n"
                        "- `S` — `<name>_annotated.txt`\n"
                        "- `X` — `<name>_annotated.c`\n"
                        "- `R` — `<name>_annotated.r2`\n"
                        "- `E` — `<name>_annotated_ghidra.py`\n"
                        "- `O` / `o` — Open in external editor\n"
                        "- `I` / `i` — Import from external editor\n\n"
                        "**Close this help**: `Esc` / `q` / `F1`\n\n"
                        "**Quit app**: `Ctrl+Q`\n"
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
        #chain-pane:focus-within,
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
        App.layout-2col #main-grid {
            grid-columns: 35 1fr 0;
        }
        App.layout-2col #ioc-pane {
            display: none;
        }
        App.layout-focus-detail #main-grid {
            grid-size: 1 1;
            grid-columns: 1fr;
        }
        App.layout-focus-detail #chain-pane,
        App.layout-focus-detail #ioc-pane {
            display: none;
        }
        App.layout-focus-chain #main-grid {
            grid-columns: 1fr 0 0;
        }
        App.layout-focus-chain #detail-pane,
        App.layout-focus-chain #ioc-pane {
            display: none;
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
            # Annotations
            Binding('K', 'add_comment', 'Comment'),
            Binding('L', 'add_line_comment', 'Line'),
            Binding('N', 'rename_function', 'Rename'),
            Binding('V', 'rename_var', 'Var'),
            Binding('t', 'cycle_tag', 'Tag'),
            # Navigation
            Binding('G', 'goto_address', 'GoTo'),
            Binding('H', 'history_back', '< Back'),
            Binding('J', 'history_forward', 'Fwd >'),
            # Actions
            Binding('y', 'yank_pseudocode', 'Yank'),
            Binding('x', 'show_xrefs', 'Xrefs'),
            # Export & Editor
            Binding('S', 'export_txt', 'Export txt'),
            Binding('X', 'export_c', 'Export c'),
            Binding('R', 'export_r2', 'Export r2'),
            Binding('E', 'export_ghidra', 'Export Ghidra'),
            Binding('O', 'open_in_editor', 'Editor'),
            Binding('I', 'import_from_editor', 'Import'),
            # Lowercase aliases — some terminals don't distinguish Shift
            Binding('o', 'open_in_editor', '', show=False),
            Binding('i', 'import_from_editor', '', show=False),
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
        # ----------------------------------------------------------
        # Global binding check — T9 + T10
        # ----------------------------------------------------------
        def check_action(self, action: str, parameters: tuple):
            modal_active = len(self.screen_stack) > 1
            if modal_active:
                if action in ('quit', 'help', 'cycle_layout',
                              'pane_prev', 'pane_next',
                              'ghidra_goto', 'copy_details', 'diff',
                              'add_comment', 'add_line_comment',
                              'rename_function', 'rename_var', 'cycle_tag',
                              'goto_address', 'history_back', 'history_forward',
                              'yank_pseudocode', 'show_xrefs',
                              'export_txt', 'export_c', 'export_r2',
                              'export_ghidra', 'open_in_editor',
                              'import_from_editor', 'search'):
                    return False
            return True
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
                f"[b]{escape(s['binary_name'])}[/b]  |  "
                f"[{color}]{escape(s['verdict'])}[/] "
                f"(score {s['score']:.1f}, evidence={s['evidence']})  |  "
                f"lang={escape(s['language'])} fw={escape(s['framework'])}  |  "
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
            self._main_screen = self.screen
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
            self._building_tree = True
            try:
                tree.clear()
                tree.show_root = False
                chain = self.session['chain'] or {}
                if chain.get('phases'):
                    chain_node = tree.root.add("ATTACK CHAIN", expand=True)
                    for phase in chain['phases']:
                        label = (f"{escape(phase['label'])} "
                                 f"({len(phase['steps'])})")
                        phase_node = chain_node.add(label, expand=False)
                        for step in phase['steps']:
                            detail = step.get('detail', '?')
                            conf = step.get('confidence', '?')
                            phase_node.add_leaf(
                                f"[{escape(conf)}] {escape(detail[:60])}",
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
                                 f"{tag_pfx}{escape(display[:40])}")
                        rank_node.add_leaf(
                            label,
                            data={'type': 'ranking',
                                  'function': item['function'],
                                  'address': addr,
                                  'score': item['score'],
                                  'reasons': item.get('reasons', [])})
                else:
                    if self.session.get('legacy_corrupt'):
                        tree.root.add_leaf(
                            "Legacy corrupt JSON — re-run: rpda --tui <binary>")
                    else:
                        tree.root.add_leaf("No ranking available")
            finally:
                self._building_tree = False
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
        def on_tree_node_highlighted(self, event: Tree.NodeHighlighted):
            """Auto-load detail when cursor moves (arrows)."""
            if getattr(self, '_building_tree', False):
                return
            data = event.node.data
            if not data:
                return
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
                rendered = apply_var_renames(code[:150], vr)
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
                if len(code) > 150:
                    md.append(f"      // ... ({len(code) - 150} more lines)")
                md.append("```")
            md.append("\n*K=comment | L=line | N=rename | V=var | t=tag | "
                      "y=yank | x=xrefs | O=editor | I=import*")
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
            md.append("\n*Select an item from the tree.*")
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
            hashes = iocs.get('hashes') or {}
            if isinstance(hashes, dict):
                for k, items in hashes.items():
                    if isinstance(items, list) and items:
                        total += len(items)
                        md.append(f"**{k.upper()}** ({len(items)}):")
                        for it in items[:3]:
                            v = it.get('value', '?') if isinstance(it, dict) else str(it)
                            md.append(f"- `{v}`")
            if total == 0:
                md.append("*No IOCs.*")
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
        # Layout cycle — T4
        # ----------------------------------------------------------
        def action_cycle_layout(self):
            for l in self._LAYOUTS:
                try:
                    self.remove_class(l)
                except Exception:
                    pass
            self._layout_idx = (self._layout_idx + 1) % len(self._LAYOUTS)
            new_layout = self._LAYOUTS[self._layout_idx]
            try:
                self.add_class(new_layout)
            except Exception:
                pass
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
        # Basic actions
        # ----------------------------------------------------------
        def action_quit_force(self):
            self.exit()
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
                                  f"{v.get('type', '?')} - {v.get('function', '?')}")
                if delta['fixed']:
                    md.append("\n**Fixed**:")
                    for v in delta['fixed'][:10]:
                        md.append(f"- [{v.get('severity', 0):.1f}] "
                                  f"{v.get('type', '?')} - {v.get('function', '?')}")
                self.query_one("#detail-md", Markdown).update("\n".join(md))
            except Exception as e:
                self.notify(f"Diff failed: {e}")
        # ----------------------------------------------------------
        # Selection helper — T3
        # ----------------------------------------------------------
        def _require_selection(self) -> Optional[str]:
            try:
                tree = self.query_one("#chain-tree", Tree)
                node = tree.cursor_node
                if node and node.data and node.data.get('type') == 'ranking':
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
            self.notify("No function selected — press Enter on a function")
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
                PromptScreen(f"Line comment for {addr} - <line>: <text>",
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
                self._annotations.set_var_rename(self._sha, addr, old, new)
                self.notify(f"Renamed var {old} -> {new}")
                if self.selected.get('type') == 'ranking':
                    self._show_ranking(self.selected)
            self.push_screen(
                PromptScreen(f"Var rename for {addr} - <old> <new>",
                             "arg_0 buffer", ""),
                on_close,
            )
        # ----------------------------------------------------------
        # Go to address
        # ----------------------------------------------------------
        def action_goto_address(self):
            def on_close(value):
                if value is None:
                    return
                text = (value or '').strip()
                if not text:
                    return
                try:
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
            self.push_screen(
                PromptScreen("Go to address", "0x1800011a4", ""),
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
            if not cg or not cg.get('forward') and not cg.get('reverse'):
                self.notify("Call graph not available "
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
        # Exports — T14
        # ----------------------------------------------------------
        def _export_dir(self) -> Path:
            if self.analyzer is not None:
                base = Path(getattr(self.analyzer, 'output_dir',
                                    self.session.get('output_dir',
                                                     './analysis_output')))
            else:
                base = Path(self.session.get('output_dir',
                                             './analysis_output'))
            sha = self.session.get('sha256', '?')
            if sha and sha != '?':
                safe = re.sub(r'[^A-Za-z0-9_.-]', '_',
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
                self.notify("Nothing to export — no annotations yet")
                return False
            return True
        def action_export_txt(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_text(
                    self._sha, self.session['functions'])
                path = self._export_dir() / f"{self._safe_name()}_annotated.txt"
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
                path = self._export_dir() / f"{self._safe_name()}_annotated.c"
                path.write_text(text, encoding='utf-8')
                self.notify(f"Saved {path.name}")
            except Exception as e:
                self.notify(f"Export failed: {e}")
        def action_export_r2(self):
            if not self._export_guard():
                return
            try:
                text = self._annotations.export_r2(self._sha)
                path = self._export_dir() / f"{self._safe_name()}_annotated.r2"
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
                if node and node.data and node.data.get('type') == 'ranking':
                    return node.data.get('address')
            except Exception:
                pass
            if self.selected and self.selected.get('type') == 'ranking':
                return self.selected.get('address')
            return None
        def action_open_in_editor(self):
            addr = self._get_selected_addr()
            try:
                if addr:
                    text = self._annotations.export_c_function(
                        self._sha, addr, self.session['functions'])
                    safe_addr = re.sub(r'[^A-Za-z0-9_.-]', '_', addr)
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
                self.notify(f"File at {path.name} — no editor found")
                return
            extra_args = self._resolve_editor_args()
            cmd = [editor] + extra_args + [str(path)]
            try:
                with self.suspend():
                    rc = subprocess.call(cmd)
                # Wake up: force redraw + refocus so next keypress lands
                try:
                    import time as _time
                    _time.sleep(0.05)
                    self.refresh(layout=True)
                    self.query_one("#chain-tree", Tree).focus()
                except Exception:
                    pass
                scope = f" ({addr})" if addr else ""
                self.notify(
                    f"Editor closed (rc={rc}){scope}. Press I to reimport.")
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
                        f.write(f"[{_dt.datetime.now().isoformat()}] {msg}\n")
                except Exception:
                    pass
            _log("=" * 60)
            _log("action_import_from_editor CALLED")
            _log(f"  _editor_last_path = {self._editor_last_path!r}")
            _log(f"  _editor_single_addr = {self._editor_single_addr!r}")
            _log(f"  _sha = {self._sha!r}")
            _log(f"  selected = {self.selected!r}")
            path = None
            source = None
            # 1) Preferred: file we just opened via O
            try:
                if (self._editor_last_path
                        and Path(self._editor_last_path).exists()):
                    path = Path(self._editor_last_path)
                    source = "editor_last_path"
            except Exception as e:
                _log(f"  check editor_last_path failed: {e}")
            if not path:
                # 2) Fallback: full-file export
                try:
                    full = (self._export_dir()
                            / f"{self._safe_name()}_annotated.c")
                    _log(f"  fallback1: {full} exists={full.exists()}")
                    if full.exists():
                        path = full
                        source = "full_export"
                except Exception as e:
                    _log(f"  fallback1 failed: {e}")
            if not path:
                # 3) Last resort: most recently modified single-func .c
                try:
                    export_dir = self._export_dir()
                    _log(f"  fallback2: glob in {export_dir}")
                    c_files = sorted(
                        export_dir.glob(f"{self._safe_name()}_*.c"),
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
            if not target_addr and self.selected \
                    and self.selected.get('type') == 'ranking':
                target_addr = self.selected.get('address')
            _log(f"  target_addr = {target_addr!r}")
            _log(f"  file size = {path.stat().st_size} bytes")
            try:
                _log(f"  first 200 chars: {path.read_text(encoding='utf-8', errors='ignore')[:200]!r}")
            except Exception as e:
                _log(f"  preview failed: {e}")
            try:
                _log("  calling import_c...")
                n = self._annotations.import_c(
                    self._sha, path, self.session['functions'])
                _log(f"  import_c returned n={n}")
            except Exception as e:
                _log(f"  EXCEPTION in import_c: {type(e).__name__}: {e}")
                import traceback
                _log(traceback.format_exc())
                self.notify(f"Import failed: {e}")
                return
            self.notify(f"Reimported {n} function(s) from {path.name}")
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
                _log(f"  jumped to first ranking item {item['address']}")
# ----------------------------------------------------------------------
# Public entrypoint
# ----------------------------------------------------------------------
def run_tui(analysis_results: Dict, analyzer=None,
            editor: Optional[str] = None) -> int:
    """Run the TUI. Returns 0 on success, 1 on failure."""
    if not _TEXTUAL_OK:
        print("Error: textual not installed.")
        print("Install with:  pip install textual")
        return 1
    try:
        session = _prepare_session(analysis_results, analyzer)
        app = RpdaApp(session, analysis_results, analyzer)
        if editor:
            app._cli_editor = editor
        app.run()
        return 0
    except Exception as e:
        print(f"TUI failed: {e}")
        import traceback
        traceback.print_exc()
        return 1

