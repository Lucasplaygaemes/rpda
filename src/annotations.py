"""Persistent analyst annotations per (sha256, address).
Storage: ~/.rpda/annotations.json
Schema (v2):
  {
    "<sha256>": {
      "<addr>": {
        "comment":       "function-level note or null",
        "name":          "renamed function or null",
        "tag":           "safe|malicious|suspect|analyzed|null",
        "line_comments": {"5": "line 5 note", ...},
        "var_renames":   {"arg_0": "buffer", ...},
        "updated_at":    "ISO8601"
      }
    }
  }
"""
import datetime
import json
import re
from pathlib import Path
from typing import Dict, List, Optional
class AnnotationStore:
    def __init__(self, root: Optional[str] = None):
        self.root = Path(root) if root else Path.home() / '.rpda'
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / 'annotations.json'
        self._data: Dict = self._load()
    def _load(self) -> Dict:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self.path.read_text(encoding='utf-8'))
        except Exception:
            return {}
    def _save(self):
        try:
            self.path.write_text(
                json.dumps(self._data, indent=2, ensure_ascii=False),
                encoding='utf-8',
            )
        except Exception:
            pass
    @staticmethod
    def _now() -> str:
        return datetime.datetime.utcnow().isoformat() + 'Z'
    def _get(self, sha256: str, addr: str) -> Dict:
        return self._data.get(sha256, {}).get(addr, {})
    def _set(self, sha256: str, addr: str, **kwargs):
        bucket = self._data.setdefault(sha256, {})
        entry = bucket.setdefault(addr, {})
        entry.update(kwargs)
        entry['updated_at'] = self._now()
        self._save()
    # ---- function-level ----
    def get_comment(self, sha256: str, addr: str) -> Optional[str]:
        return self._get(sha256, addr).get('comment')
    def set_comment(self, sha256: str, addr: str, text: str):
        self._set(sha256, addr, comment=text or None)
    def get_name(self, sha256: str, addr: str) -> Optional[str]:
        return self._get(sha256, addr).get('name')
    def set_name(self, sha256: str, addr: str, name: str):
        self._set(sha256, addr, name=name or None)
    def get_tag(self, sha256: str, addr: str) -> Optional[str]:
        return self._get(sha256, addr).get('tag')
    def set_tag(self, sha256: str, addr: str, tag: str):
        self._set(sha256, addr, tag=tag or None)
    # ---- line-level ----
    def get_line_comments(self, sha256: str, addr: str) -> Dict[str, str]:
        return self._get(sha256, addr).get('line_comments') or {}
    def set_line_comment(self, sha256: str, addr: str, line_no: int, text: str):
        bucket = self._data.setdefault(sha256, {})
        entry = bucket.setdefault(addr, {})
        lc = entry.get('line_comments') or {}
        key = str(line_no)
        if text:
            lc[key] = text
        else:
            lc.pop(key, None)
        entry['line_comments'] = lc
        entry['updated_at'] = self._now()
        self._save()
    # ---- variable renames ----
    def get_var_renames(self, sha256: str, addr: str) -> Dict[str, str]:
        return self._get(sha256, addr).get('var_renames') or {}
    def set_var_rename(self, sha256: str, addr: str, old: str, new: str):
        bucket = self._data.setdefault(sha256, {})
        entry = bucket.setdefault(addr, {})
        vr = entry.get('var_renames') or {}
        if new:
            vr[old] = new
        else:
            vr.pop(old, None)
        entry['var_renames'] = vr
        entry['updated_at'] = self._now()
        self._save()
    # ---- queries ----
    def all_for(self, sha256: str) -> Dict:
        return self._data.get(sha256, {})
    def rename_map(self, sha256: str) -> Dict[str, str]:
        out = {}
        for addr, entry in self._data.get(sha256, {}).items():
            if entry.get('name'):
                out[addr] = entry['name']
        return out
    # ==================================================================
    # Exports
    # ==================================================================
    def export_text(self, sha256: str, functions: List[Dict]) -> str:
        data = self._data.get(sha256, {})
        if not data:
            return f"# No annotations for {sha256}\n"
        out = ["# rpda annotated report", f"# SHA256: {sha256}", ""]
        func_by_addr = {}
        for fn in functions:
            if isinstance(fn, dict):
                func_by_addr[fn.get('address', '')] = fn
        for addr in sorted(data.keys()):
            entry = data[addr]
            fn = func_by_addr.get(addr) or {}
            display = entry.get('name') or fn.get('name') or addr
            out.append("=" * 78)
            out.append(f"FUNCTION : {display}")
            out.append(f"ADDRESS  : {addr}")
            if entry.get('tag'):
                out.append(f"TAG      : {entry['tag']}")
            if entry.get('comment'):
                out.append(f"COMMENT  : {entry['comment']}")
            vr = entry.get('var_renames') or {}
            if vr:
                out.append("VAR RENAMES:")
                for old, new in vr.items():
                    out.append(f"  {old} -> {new}")
            lc = entry.get('line_comments') or {}
            if lc:
                out.append("LINE COMMENTS:")
                for k in sorted(lc.keys(), key=lambda x: int(x) if x.isdigit() else 0):
                    out.append(f"  L{k}: {lc[k]}")
            out.append("")
        return "\n".join(out)
    def export_c(self, sha256: str, functions: List[Dict]) -> str:
        data = self._data.get(sha256, {})
        func_by_addr = {}
        for fn in functions:
            if isinstance(fn, dict):
                func_by_addr[fn.get('address', '')] = fn
        out = ["// rpda annotated pseudocode", f"// SHA256: {sha256}", ""]
        def _addr_key(a):
            try:
                return int(a, 16) if a.startswith('0x') else 0
            except (ValueError, AttributeError):
                return 0
        for addr in sorted(data.keys(), key=_addr_key):
            entry = data[addr]
            fn = func_by_addr.get(addr)
            if not fn:
                continue
            display = entry.get('name') or fn.get('name') or addr
            code = fn.get('code_lines') or []
            vr = entry.get('var_renames') or {}
            lc = entry.get('line_comments') or {}
            out.append("// =================================================")
            out.append(f"// FUNCTION : {display}")
            out.append(f"// ADDRESS  : {addr}")
            if entry.get('tag'):
                out.append(f"// TAG      : {entry['tag']}")
            if entry.get('comment'):
                for line in entry['comment'].splitlines():
                    out.append(f"// COMMENT  : {line}")
            out.append("// =================================================")
            for i, line in enumerate(code, start=1):
                rendered = line
                for old, new in vr.items():
                    rendered = re.sub(
                        r'\b' + re.escape(old) + r'\b', new, rendered)
                cmt = lc.get(str(i))
                if cmt:
                    out.append(f"{rendered}  // [rpda] {cmt}")
                else:
                    out.append(rendered)
            out.append("")
        return "\n".join(out)
    def export_c_function(self, sha256: str, addr: str,
                          functions: List[Dict]) -> str:
        fn = None
        for f in functions:
            if isinstance(f, dict) and f.get('address') == addr:
                fn = f
                break
        if not fn:
            return f"// Function {addr} not found\n"
        entry = self._get(sha256, addr)
        display = entry.get('name') or fn.get('name') or addr
        code = fn.get('code_lines') or []
        vr = entry.get('var_renames') or {}
        lc = entry.get('line_comments') or {}
        out = ["// rpda annotated function", ""]
        out.append("// =================================================")
        out.append(f"// FUNCTION : {display}")
        out.append(f"// ADDRESS  : {addr}")
        if entry.get('tag'):
            out.append(f"// TAG      : {entry['tag']}")
        if entry.get('comment'):
            for line in entry['comment'].splitlines():
                out.append(f"// COMMENT  : {line}")
        out.append("// =================================================")
        for i, line in enumerate(code, start=1):
            rendered = line
            for old, new in vr.items():
                rendered = re.sub(r'\b' + re.escape(old) + r'\b', new, rendered)
            cmt = lc.get(str(i))
            if cmt:
                out.append(f"{rendered}  // [rpda] {cmt}")
            else:
                out.append(rendered)
        return "\n".join(out) + "\n"
    def import_c(self, sha256: str, c_path, functions: List[Dict]) -> int:
        """Parse an edited .c file and merge back into annotations.
        Accepts ALL of these (any line with `// text`):
          - inline after code:      `foo(); // note`    or  `foo();// note`
          - standalone before code: `// note` on its own line → next code line
          - standalone at end:      `// note` after `}` → last code line
          - inside header:          `// note` between `// ADDRESS` and `// ===`
                                    → appended to function comment
          - `// COMMENT : ...`      → function comment (multi-line supported)
          - `// [rpda] ...`         → same as above, `[rpda]` prefix stripped
        Section markers like `//[00]` (no space after //) are ignored.
        URLs inside strings (`"http://..."`) are not mistaken for comments.
        """
        import re as _re
        from pathlib import Path as _P
        import datetime as _dt
        debug_path = _P.home() / '.rpda' / 'import_parse.log'
        debug_path.parent.mkdir(parents=True, exist_ok=True)
        def _log(msg):
            try:
                with debug_path.open('a', encoding='utf-8') as f:
                    f.write(f"[{_dt.datetime.now().isoformat()}] {msg}\n")
            except Exception:
                pass
        text = _P(c_path).read_text(encoding='utf-8', errors='ignore')
        _log(f"=== import_c {c_path.name} ({len(text)} bytes) ===")
        # Block splitter
        blocks = []
        current = None
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith('// FUNCTION'):
                if current:
                    blocks.append(current)
                current = {'lines': [raw_line]}
            elif current is not None:
                current['lines'].append(raw_line)
        if current:
            blocks.append(current)
        _log(f"  {len(blocks)} block(s)")
        def _strip_rpda(raw: str) -> str:
            """Remove optional [rpda]/[RPDA] prefix and strip whitespace."""
            m = _re.match(r'\s*\[rpda\]\s*(.*)$', raw, _re.IGNORECASE)
            if m:
                return m.group(1).strip()
            return raw.strip()
        updated = 0
        for block in blocks:
            addr = None
            name = None
            tag = None
            comment_lines: List[str] = []
            code_lines: List[str] = []
            in_header = True
            for line in block['lines']:
                s = line.strip()
                # Known header markers — only valid before closing ===
                if s.startswith('// FUNCTION'):
                    m = _re.match(r'//\s*FUNCTION\s*:\s*(.+)', s)
                    if m:
                        name = m.group(1).strip()
                    continue
                if s.startswith('// ADDRESS'):
                    m = _re.match(
                        r'//\s*ADDRESS\s*:\s*(0x[0-9a-fA-F]+)', s)
                    if m:
                        addr = m.group(1)
                    continue
                if s.startswith('// TAG'):
                    m = _re.match(r'//\s*TAG\s*:\s*(\S+)', s)
                    if m:
                        tag = m.group(1).strip()
                    continue
                if s.startswith('// COMMENT'):
                    m = _re.match(r'//\s*COMMENT\s*:\s*(.*)$', s)
                    if m:
                        comment_lines.append(m.group(1).rstrip())
                    continue
                if s.startswith('// ==='):
                    if addr and name:
                        in_header = False
                    continue
                # Raw `// text` inside header (after FUNCTION+ADDRESS, before ===)
                # → append to function comment
                if in_header and s.startswith('//'):
                    m = _re.match(r'^//\s?(.*)$', s)
                    if m:
                        txt = m.group(1).rstrip()
                        if txt:
                            comment_lines.append(txt)
                    continue
                if not in_header:
                    code_lines.append(line)
            if not addr:
                _log("  block skipped (no ADDRESS)")
                continue
            # Extract line comments from code region
            new_lc: Dict[str, str] = {}
            pending: Optional[str] = None
            code_no = 0
            last_code_no = 0
            for line in code_lines:
                s = line.strip()
                if not s:
                    continue
                # Standalone comment on its own line: `// text`
                m_st = _re.match(r'^//\s+(.*)$', s)
                if m_st:
                    cmt = _strip_rpda(m_st.group(1))
                    if cmt:
                        pending = cmt
                    continue
                # Real code line
                code_no += 1
                last_code_no = code_no
                # Inline comment: `... // text`
                # `(?<!:)` prevents matching `http://` and similar URLs
                m_in = _re.search(r'(?<!:)\s*//\s+(.*)$', line)
                if m_in:
                    cmt = _strip_rpda(m_in.group(1))
                    if cmt:
                        new_lc[str(code_no)] = cmt
                    pending = None
                elif pending is not None:
                    new_lc[str(code_no)] = pending
                    pending = None
            # Leftover `pending` from a trailing standalone comment
            if pending and last_code_no > 0:
                new_lc[str(last_code_no)] = pending
                _log(f"    trailing pending attached to L{last_code_no}")
            _log(f"  block {addr}: "
                 f"name={name!r} tag={tag!r} "
                 f"comment_lines={comment_lines} "
                 f"new_lc={new_lc} code_no={code_no}")
            entry_updated = False
            # ---- Comment (multi-line) ----
            new_comment = '\n'.join(comment_lines) if comment_lines else None
            old_comment = self.get_comment(sha256, addr)
            if new_comment != old_comment:
                _log(f"    comment: {old_comment!r} -> {new_comment!r}")
                self.set_comment(sha256, addr, new_comment or '')
                entry_updated = True
            # ---- Name ----
            if name:
                orig_name = next(
                    (f.get('name') for f in functions
                     if isinstance(f, dict) and f.get('address') == addr),
                    None)
                old_name = self.get_name(sha256, addr)
                if name != addr and name != orig_name and name != old_name:
                    _log(f"    name: {old_name!r} -> {name!r}")
                    self.set_name(sha256, addr, name)
                    entry_updated = True
                elif name == orig_name and old_name:
                    _log(f"    name: {old_name!r} -> (cleared)")
                    self.set_name(sha256, addr, '')
                    entry_updated = True
            # ---- Tag ----
            if tag and tag in ('safe', 'malicious', 'suspect', 'analyzed'):
                old_tag = self.get_tag(sha256, addr)
                if tag != old_tag:
                    _log(f"    tag: {old_tag!r} -> {tag!r}")
                    self.set_tag(sha256, addr, tag)
                    entry_updated = True
            # ---- Line comments ----
            old_lc = self.get_line_comments(sha256, addr)
            if new_lc != old_lc:
                _log(f"    line_comments: {old_lc} -> {new_lc}")
                for k in old_lc:
                    if k not in new_lc:
                        self.set_line_comment(sha256, addr, int(k), '')
                for k, v in new_lc.items():
                    self.set_line_comment(sha256, addr, int(k), v)
                entry_updated = True
            if entry_updated:
                updated += 1
                _log(f"    => CHANGED (n={updated})")
            else:
                _log("    => no change")
        _log(f"  RESULT: {updated} function(s)")
        return updated
    def export_r2(self, sha256: str) -> str:
        out = [
            f"# rpda annotations for {sha256}",
            "# Usage: r2 binary  ->  . script.r2",
            "",
        ]
        data = self._data.get(sha256, {})
        for addr in sorted(data.keys()):
            entry = data[addr]
            if entry.get('comment'):
                c = entry['comment'].replace('\n', ' ').replace('"', "'")
                out.append(f'CC "{c}" @ {addr}')
            if entry.get('name'):
                n = entry['name'].replace(' ', '_')
                out.append(f'afn {n} @ {addr}')
            for old, new in (entry.get('var_renames') or {}).items():
                out.append(f'afvn {old} {new} @ {addr}')
        return "\n".join(out) + "\n"
    def export_ghidra(self, sha256: str) -> str:
        out = [
            "# rpda annotations — Ghidra Python script",
            "# Run via: Script Manager -> Run",
            "",
            "from ghidra.program.model.listing import CodeUnit",
            "from ghidra.program.model.symbol import SourceType",
            "",
            "def set_comment(addr_str, text):",
            "    try:",
            "        addr = toAddr(addr_str)",
            "        cu = currentProgram.getListing().getCodeUnitAt(addr)",
            "        if cu:",
            "            cu.setComment(CodeUnit.PLATE_COMMENT, text[:1024])",
            "    except Exception as e:",
            "        print('comment failed', addr_str, e)",
            "",
            "def rename_function(addr_str, new_name):",
            "    try:",
            "        addr = toAddr(addr_str)",
            "        f = getFunctionAt(addr)",
            "        if f:",
            "            f.setName(new_name, SourceType.USER_DEFINED)",
            "    except Exception as e:",
            "        print('rename failed', addr_str, e)",
            "",
            "print('rpda: applying annotations...')",
            "",
        ]
        data = self._data.get(sha256, {})
        for addr in sorted(data.keys()):
            entry = data[addr]
            if entry.get('comment'):
                c = entry['comment'].replace('"', "'").replace('\n', ' ')
                out.append(f'set_comment("{addr}", "{c}")')
            if entry.get('name'):
                n = entry['name'].replace(' ', '_').replace('"', "'")
                out.append(f'rename_function("{addr}", "{n}")')
        out.append("")
        out.append("print('rpda: done')")
        return "\n".join(out) + "\n"
def apply_var_renames(code_lines: List[str], renames: Dict[str, str]) -> List[str]:
    if not renames:
        return code_lines
    compiled = {old: re.compile(r'\b' + re.escape(old) + r'\b') for old in renames}
    out = []
    for line in code_lines:
        for old, pat in compiled.items():
            line = pat.sub(renames[old], line)
        out.append(line)
    return out

