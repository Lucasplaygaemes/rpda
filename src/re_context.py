"""RE context gathering: toolchain, entrypoints, resources, hashes."""
import hashlib
import json
import re
from typing import Dict, List, Optional
from .config import logger
from .constants import CAPABILITY_FAMILIES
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
            ctx['program_identity'] = self._build_program_identity(pe)
        except Exception as e:
            logger.debug(f"Program identity summary failed: {e}")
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
    @staticmethod
    def _normalize_import_symbol(value: str) -> str:
        symbol = (value or '').strip()
        if '!' in symbol:
            symbol = symbol.rsplit('!', 1)[-1]
        for prefix in ('sym.imp.', 'imp.', '__imp_'):
            if symbol.lower().startswith(prefix):
                symbol = symbol[len(prefix):]
                break
        if symbol.startswith('?'):
            symbol = symbol[1:].split('@', 1)[0]
        symbol = symbol.rsplit('::', 1)[-1].rsplit('.', 1)[-1]
        # r2 style `KERNEL32.dll_CreateFileA` leaves a `dll_` prefix
        symbol = re.sub(r'^(?:dll|exe|sys|drv|ocx)_', '', symbol, flags=re.I)
        symbol = symbol.lstrip('_')
        symbol = re.sub(r'@\d+$', '', symbol)
        return symbol.lower()
    def _build_program_identity(self, pe: PE) -> Dict:
        """Describe PE format facts and imported-API behavior hints."""
        headers = pe.headers or {}
        imports = []
        for library in pe.imports or []:
            for function in library.get('functions') or []:
                name = function.get('name')
                if name:
                    imports.append(str(name))
        normalized_imports = {
            self._normalize_import_symbol(name): name for name in imports
        }

        is_dll = bool(headers.get('is_dll'))
        subsystem = str(headers.get('subsystem') or 'unknown').lower()
        if is_dll:
            kind = 'dll'
            kind_evidence = ['PE characteristics: DLL']
        elif subsystem == 'gui':
            kind = 'windows_gui_executable'
            kind_evidence = ['PE optional-header subsystem: GUI']
        elif subsystem == 'console':
            kind = 'windows_console_executable'
            kind_evidence = ['PE optional-header subsystem: console']
        elif subsystem == 'native':
            kind = 'native_subsystem_executable'
            kind_evidence = ['PE optional-header subsystem: native']
        else:
            kind = 'pe_executable'
            kind_evidence = [
                f"PE optional-header subsystem: {subsystem}"]

        capability_evidence = {}
        for family, apis in CAPABILITY_FAMILIES.items():
            matches = [
                normalized_imports[api.lower()]
                for api in apis if api.lower() in normalized_imports
            ]
            if matches:
                capability_evidence[family] = sorted(set(matches))

        roles = []
        service_apis = {
            'startservicectrldispatcherw',
            'startservicectrldispatchera',
            'registerservicectrlhandlerw',
            'registerservicectrlhandlera',
        }
        if service_apis & normalized_imports.keys():
            roles.append({
                'name': 'windows_service_candidate',
                'evidence': sorted(
                    normalized_imports[name]
                    for name in service_apis & normalized_imports.keys()),
            })
        network_apis = {
            'winhttpopen', 'internetopenw', 'internetopena',
            'winhttpsendrequest', 'internetopenurlw', 'internetopenurla',
        }
        if network_apis & normalized_imports.keys():
            roles.append({
                'name': 'network_client_candidate',
                'evidence': sorted(
                    normalized_imports[name]
                    for name in network_apis & normalized_imports.keys()),
            })
        gui_apis = {
            'createwindowexw', 'createwindowexa',
            'registerclassexw', 'registerclassexa',
            'getmessagew', 'dispatchmessagew',
        }
        if gui_apis & normalized_imports.keys():
            roles.append({
                'name': 'event_driven_gui_candidate',
                'evidence': sorted(
                    normalized_imports[name]
                    for name in gui_apis & normalized_imports.keys()),
            })

        resource_types: Dict[str, int] = {}
        embedded_payloads = []
        for resource in pe.resources or []:
            resource_type = str(resource.get('type') or 'unknown')
            resource_types[resource_type] = (
                resource_types.get(resource_type, 0) + 1)
            if resource.get('magic') in (
                    'PE_EXECUTABLE', 'ELF_EXECUTABLE', 'ZIP'):
                embedded_payloads.append({
                    'type': resource_type,
                    'name': resource.get('name'),
                    'magic': resource.get('magic'),
                    'size': resource.get('size', 0),
                    'rva': resource.get('rva'),
                })

        return {
            'kind': kind,
            'kind_confidence': 'high',
            'kind_evidence': kind_evidence,
            'arch': headers.get('arch'),
            'subsystem': headers.get('subsystem'),
            'export_name': headers.get('export_dll_name') or None,
            'version_info': dict(getattr(pe, 'version_info', {}) or {}),
            'capability_evidence': capability_evidence,
            'role_hints': roles,
            'resource_types': dict(sorted(resource_types.items())),
            'embedded_payloads': embedded_payloads[:50],
            'embedded_payloads_omitted': max(
                0, len(embedded_payloads) - 50),
        }
    def _detect_real_entrypoints(self, pe: PE) -> List[Dict]:
        out: List[Dict] = []
        by_addr = {}
        def add(name, va, kind, source, confidence):
            if va is None:
                return
            try:
                addr = hex(int(va)) if isinstance(va, int) else str(va)
            except Exception:
                return
            if addr in by_addr:
                evidence = by_addr[addr]['evidence']
                item = {'source': source, 'confidence': confidence}
                if item not in evidence:
                    evidence.append(item)
                return
            item = {
                'name': str(name),
                'addr': addr,
                'kind': kind,
                'confidence': confidence,
                'evidence': [{'source': source, 'confidence': confidence}],
            }
            by_addr[addr] = item
            out.append(item)
        # 1. PE entry
        if pe.headers.get('entry_va'):
            add('entry0', pe.headers['entry_va'], 'pe_entry',
                'PE optional-header entry RVA', 0.99)
        # 1b. CLR entry method (the managed program's actual starting point)
        managed = getattr(self, '_managed_analysis', {}) or {}
        managed_entry = managed.get('entrypoint')
        if managed_entry:
            add(
                managed_entry.get('name', 'managed_entry'),
                managed_entry.get('addr'),
                'clr_managed',
                'CLR metadata entry token',
                0.99,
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
                            add(short, addr, 'crt_main',
                                'recognized function symbol', 0.85)
                        else:
                            s = str(addr)
                            add(short, int(s, 16) if s.startswith('0x') else int(s),
                                'crt_main', 'recognized function symbol', 0.85)
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"CRT main scan failed: {e}")
        # 3. TLS callbacks
        try:
            # `itj` = file hashes in r2 (not TLS). Entry points of type
            # 'tls' come from `iej`.
            raw = self._execute_radare2_command('iej')
            if raw and raw.strip():
                tls = [e for e in (json.loads(raw) or [])
                       if isinstance(e, dict)
                       and str(e.get('type', '')).lower() == 'tls']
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
                            if str(v).startswith('0x') else int(v), 'tls',
                            'PE TLS callback directory', 0.95)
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
                    int(va, 16) if isinstance(va, str) else va, 'export',
                    'PE export table', 0.75)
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

