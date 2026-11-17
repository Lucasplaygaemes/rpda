"""RE context gathering: toolchain, entrypoints, resources, hashes."""
import hashlib
import json
from typing import Dict, List, Optional
from .config import logger
from .pe import PE
class ReContextMixin:
    """Composed into ReverseEngineerAnalyzer. Adds `_gather_re_context()`."""
    def _gather_re_context(self) -> Dict:
        """Orchestrate all RE-context extraction. Never raises."""
        ctx = {
            'toolchain': {},
            'entrypoints': [],
            'resources': [],
            'hashes': {},
        }
        try:
            pe = PE(self.binary_path).parse()
        except Exception as e:
            logger.warning(f"PE parse failed: {e}")
            return ctx
        if not pe.is_valid:
            logger.warning("PE parse returned invalid structure (not PE?)")
            return ctx
        try:
            ctx['toolchain'] = pe.toolchain_summary()
        except Exception as e:
            logger.debug(f"Toolchain summary failed: {e}")
        try:
            ctx['entrypoints'] = self._detect_real_entrypoints(pe)
        except Exception as e:
            logger.debug(f"Entrypoint detection failed: {e}")
        managed = getattr(self, '_managed_analysis', {}) or {}
        if managed:
            ctx['managed_analysis'] = {
                key: value for key, value in managed.items()
                if key not in ('functions', 'strings')
            }
        try:
            ctx['resources'] = pe.resources
        except Exception as e:
            logger.debug(f"Resource enumeration failed: {e}")
        try:
            hashes = {
                'sha256': self._compute_file_sha256(),
                'imphash': pe.imphash(),
                'section_hashes': pe.section_hashes(),
            }
            try:
                import ssdeep  # type: ignore
                hashes['ssdeep'] = ssdeep.hash_from_file(self.binary_path)
            except Exception:
                hashes['ssdeep'] = None
            ctx['hashes'] = hashes
        except Exception as e:
            logger.debug(f"Hash computation failed: {e}")
        return ctx
    def _detect_real_entrypoints(self, pe: PE) -> List[Dict]:
        out: List[Dict] = []
        seen = set()
        def add(name, va, kind):
            if va is None:
                return
            try:
                addr = hex(int(va)) if isinstance(va, int) else str(va)
            except Exception:
                return
            if addr in seen:
                return
            seen.add(addr)
            out.append({'name': str(name), 'addr': addr, 'kind': kind})
        # 1. PE entry
        if pe.headers.get('entry_va'):
            add('entry0', pe.headers['entry_va'], 'pe_entry')
        # 1b. CLR entry method (the managed program's actual starting point)
        managed = getattr(self, '_managed_analysis', {}) or {}
        managed_entry = managed.get('entrypoint')
        if managed_entry:
            add(
                managed_entry.get('name', 'managed_entry'),
                managed_entry.get('addr'),
                'clr_managed',
            )
        # 2. Well-known CRT/main functions (via r2)
        try:
            funcs = self._get_functions() or []
            entry_names = {
                'main', 'wmain', 'WinMain', 'wWinMain',
                'mainCRTStartup', 'wmainCRTStartup',
                'WinMainCRTStartup', 'wWinMainCRTStartup',
                'DllMain', '_DllMainCRTStartup',
                '_start', '__libc_start_main',
                'start', 'threadmain', 'wthreadmain',
            }
            lowered = {n.lower() for n in entry_names}
            for f in funcs:
                if not isinstance(f, dict):
                    continue
                fname = f.get('name', '') or ''
                short = fname.split('.')[-1]
                if short in entry_names or short.lower() in lowered:
                    addr = f.get('addr') or f.get('offset')
                    if addr is None:
                        continue
                    try:
                        if isinstance(addr, int):
                            add(short, addr, 'crt_main')
                        else:
                            s = str(addr)
                            add(short, int(s, 16) if s.startswith('0x') else int(s),
                                'crt_main')
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"CRT main scan failed: {e}")
        # 3. TLS callbacks
        try:
            raw = self._execute_radare2_command('itj')
            if raw and raw.strip():
                tls = json.loads(raw)
                callbacks = []
                if isinstance(tls, dict):
                    callbacks = tls.get('callbacks') or []
                elif isinstance(tls, list):
                    callbacks = tls
                for cb in callbacks:
                    if not isinstance(cb, dict):
                        continue
                    v = cb.get('addr') or cb.get('vaddr')
                    if v is None:
                        continue
                    try:
                        add('tls_callback',
                            v if isinstance(v, int) else int(str(v), 16)
                            if str(v).startswith('0x') else int(v), 'tls')
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"TLS scan failed: {e}")
        # 4. Exports (cap 50)
        for exp in pe.exports[:50]:
            va = exp.get('va')
            if not va:
                continue
            try:
                add(exp.get('name') or f"ord{exp.get('ordinal')}",
                    int(va, 16) if isinstance(va, str) else va, 'export')
            except Exception:
                pass
        return out
    def _compute_file_sha256(self) -> Optional[str]:
        try:
            h = hashlib.sha256()
            with open(self.binary_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

