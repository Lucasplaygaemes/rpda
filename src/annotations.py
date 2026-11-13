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
        for addr in sorted(data.keys()):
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
                    rendered = re.sub(r'\b' + re.escape(old) + r'\b', new, rendered)
                cmt = lc.get(str(i))
                if cmt:
                    rendered = rendered + f"  // [rpda] {cmt}"
                out.append(rendered)
            out.append("")
        return "\n".join(out)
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
    
