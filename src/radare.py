"""Interface with radare2: connection, commands, decompilers, call graph,
language/framework detection, and ESIL emulation."""
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict, deque
from dataclasses import asdict, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from .config import HAS_YAML, _yaml, logger
from .constants import *
from .dotnet import DotNetParseError, parse_dotnet_assembly
from .models import *
from .models import _normalize_to_dict
class RadareMixin:
    def _check_radare2(self) -> bool:
        try:
            if shutil.which('r2') is not None:
                return True
            subprocess.run(['r2', '--version'],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,
                           check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    def _connect_to_radare2(self):
        try:
            try:
                import r2pipe
                self.r2 = r2pipe.open(
                    self.binary_path,
                    ['-2', '-e', 'bin.relocs.apply=true',
                     '-e', 'scr.color=never',
                     '-e', 'scr.null=false'])
                version = '?'
                try:
                    raw = self.r2.cmd('?V')
                    if raw and raw.strip() and 'Cannot' not in raw:
                        version = raw.strip().splitlines()[0]
                except Exception:
                    pass
                logger.info(
                    f"Connected to Radare2 via r2pipe (version {version})")
                version_match = re.search(
                    r'(?<!\d)(\d+)\.(\d+)(?:\.\d+)?', version)
                if version_match:
                    major_minor = tuple(
                        int(part) for part in version_match.groups())
                    if major_minor < (4, 5):
                        logger.warning(
                            f"r2 {version} is older than 4.5 — some features "
                            f"(bin.relocs.apply, reliable call graph on PE) "
                            f"may be missing. Installing r2 >= 5.0 from source "
                            f"is strongly recommended. "
                            f"See docs/INSTALL.md."
                        )
            except ImportError:
                logger.warning("r2pipe not installed; using internal r2mini")
                import r2mini
                self.r2 = r2mini.open(
                    self.binary_path,
                    ['-2', '-e', 'bin.relocs.apply=true'])
                logger.warning(
                    "Connected via r2mini (fallback). r2mini has limited "
                    "function enumeration — if aflj returns 0 functions, "
                    "install r2pipe + radare2 >= 5.0.")
        except Exception as e:
            logger.error(f"Failed to connect to Radare2: {e}")
            raise Exception("Failed to connect to Radare2")
    def _reconnect_r2(self):
        try:
            if self.r2 is not None:
                try:
                    self.r2.quit()
                except Exception:
                    pass
                self.r2 = None
        except Exception:
            pass
        try:
            self._connect_to_radare2()
        except Exception as e:
            logger.error(f"Reconnect failed: {e}")
            return
        self._aaaa_done = False
        self._layout_cache = {}
        self._decompiler_calls_cache = {}
        self._sections_cache = None
        self._disasm_cache = {}          # ← NEW
    def _ensure_aaaa(self):
        if getattr(self, '_aaaa_done', False):
            return
        try:
            self._execute_radare2_command('aaaa')
            self._aaaa_done = True
        except Exception:
            pass
    def _execute_radare2_command(self, command: str, timeout: int = 30) -> str:
        try:
            if self.r2 is None:
                self._connect_to_radare2()
            return self.r2.cmd(command)
        except Exception as e:
            logger.warning(f"r2 command '{command}' failed: {e}; attempting reconnect")
            try:
                self._reconnect_r2()
                if self.r2 is not None:
                    return self.r2.cmd(command)
            except Exception as e2:
                logger.error(f"Reconnect failed after '{command}': {e2}")
            return ""
    def _normalize_addr(self, addr) -> Optional[str]:
        if addr is None:
            return None
        if isinstance(addr, int):
            return hex(addr)
        s = str(addr).strip()
        if not s:
            return None
        try:
            if s.isdigit():
                return hex(int(s))
            if s.lower().startswith('0x'):
                return hex(int(s, 16))
        except ValueError:
            return None
        return s.lower()
    def _normalize_line(self, line: str) -> str:
        if not line:
            return line
        line = re.sub(r'\b__\w+?_', '', line)
        line = re.sub(r'(?<![\w])_([A-Za-z]\w*)', r'\1', line)
        line = re.sub(
            r'\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?'
            r'[A-Za-z_]\w*(?:\s*\*+\s*|\s+)(?=[A-Za-z_ *\s])\)', '', line)
        line = re.sub(r'\(\s*\*\s*([A-Za-z_]\w*)\s*\)', r'\1', line)
        line = re.sub(r'\s*\(\s*', '(', line)
        line = re.sub(r'\s*\)\s*', ')', line)
        line = re.sub(r'\s*,\s*', ', ', line)
        line = re.sub(r'\s+', ' ', line).strip()
        return line
    def _detect_language_and_framework(self) -> Dict:
        profile: Dict = {
            'language': 'c',
            'framework': None,
            'confidence': 'low',
            'indicators': [],
        }
        self._ensure_aaaa()
        try:
            raw = self._execute_radare2_command('iIj')
            info = json.loads(raw) if raw else {}
            inner = info.get('info') if isinstance(info.get('info'), dict) else (info or {})
            if isinstance(inner, dict):
                bintype = str(inner.get('bintype') or '').lower()
                os_name = str(inner.get('os') or '').lower()
                arch = str(inner.get('arch') or '').lower()
                if bintype:
                    profile['indicators'].append(f'bintype={bintype}')
                if os_name:
                    profile['indicators'].append(f'os={os_name}')
                if arch:
                    profile['indicators'].append(f'arch={arch}')
                if arch == 'cil':
                    profile['language'] = 'dotnet'
                    profile['confidence'] = 'high'
        except Exception:
            pass
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            strings = []
        is_dotnet_str = False
        has_serial = False
        has_inno = False
        has_nsis = False
        has_go = False
        has_rust = False
        for s in strings:
            if not isinstance(s, dict):
                continue
            t = s.get('string') or ''
            if not t:
                continue
            tl = t.lower()
            if not is_dotnet_str:
                if ('mscorlib' in tl
                        or 'system.private.corelib' in tl
                        or 'system.runtime' in tl
                        or 'bsjb' in tl):
                    is_dotnet_str = True
            if not has_serial:
                if ('system.io.ports' in tl
                        or 'serialport' in tl
                        or 'comports' in tl):
                    has_serial = True
            if not has_inno and 'inno setup' in tl:
                has_inno = True
            if not has_nsis and ('nullsoft' in tl or 'nsis' in tl):
                has_nsis = True
            if not has_go and ('go build id' in tl
                               or 'runtime.gopanic' in tl
                               or 'runtime.main' in tl):
                has_go = True
            if not has_rust and ('rustc' in tl
                                 or 'core::panicking' in tl
                                 or 'std::rt::lang_start' in tl):
                has_rust = True
            if (is_dotnet_str and has_serial and has_inno
                    and has_nsis and has_go and has_rust):
                break
        is_dotnet = profile['language'] == 'dotnet' or is_dotnet_str
        if is_dotnet:
            profile['language'] = 'dotnet'
            profile['confidence'] = 'high'
            if not any('CLR' in ind or 'cil' in ind for ind in profile['indicators']):
                profile['indicators'].append('.NET CLR')
            if has_serial:
                profile['framework'] = 'dotnet_serial_io'
                profile['indicators'].append('SerialPort')
            if has_inno:
                profile['framework'] = 'inno_setup'
                profile['indicators'].append('Inno Setup')
            return profile
        if has_go:
            profile['language'] = 'go'
            profile['confidence'] = 'high'
            profile['indicators'].append('Go runtime')
            return profile
        if has_rust:
            profile['language'] = 'rust'
            profile['confidence'] = 'high'
            profile['indicators'].append('Rust runtime')
            return profile
        if has_nsis:
            profile['framework'] = 'nsis'
            profile['language'] = 'pascal'
            profile['confidence'] = 'medium'
            profile['indicators'].append('NSIS/Delphi')
            return profile
        if has_inno:
            profile['framework'] = 'inno_setup'
            profile['language'] = 'pascal'
            profile['confidence'] = 'medium'
            profile['indicators'].append('Inno Setup/Delphi')
            return profile
        return profile
    def _detect_available_decompilers(self) -> List[str]:
        chain = []
        try:
            core_plugins = self._execute_radare2_command('Lc')
        except Exception:
            core_plugins = ""
        if re.search(r'\bpdg\b', core_plugins):
            chain.append('pdg')
        if re.search(r'\bpdd\b', core_plugins):
            chain.append('pdd')
        chain.append('pdc')
        chain.append('pdf')
        return chain
    def _get_mitigations(self) -> Dict:
        mitigations = {'pie': False, 'nx': False, 'canary': False,
                       'relro': 'unknown', 'fortify': False}
        try:
            raw = self._execute_radare2_command('iIj')
            info = {}
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        info = data.get('info', data) or {}
                    elif isinstance(data, list) and data:
                        info = data[0] if isinstance(data[0], dict) else {}
                except json.JSONDecodeError:
                    pass
            mitigations['pie'] = bool(info.get('pic', False))
            mitigations['nx'] = bool(info.get('nx', False))
            mitigations['canary'] = bool(info.get('canary', False))
            mitigations['relro'] = info.get('relro', 'unknown') or 'unknown'
        except Exception:
            pass
        try:
            chk = self._execute_radare2_command('ii~stack_chk')
            if chk and 'stack_chk' in chk:
                mitigations['canary'] = True
            fort = self._execute_radare2_command('ii~_chk')
            if fort and '_chk' in fort:
                mitigations['fortify'] = True
        except Exception:
            pass
        return mitigations
    def _get_stack_layout(self, addr: str) -> Dict[str, Dict]:
        if addr in self._layout_cache:
            return self._layout_cache[addr]
        layout: Dict[str, Dict] = {}
        try:
            self._execute_radare2_command(f's {addr}')
            rawj = self._execute_radare2_command('afvj')
            if rawj:
                try:
                    data = json.loads(rawj)
                    items = None
                    if isinstance(data, dict):
                        items = []
                        for k in ('vars', 'bpvars', 'spvars', 'regvars'):
                            v = data.get(k)
                            if isinstance(v, list):
                                items.extend(v)
                        if not items:
                            for v in data.values():
                                if isinstance(v, list):
                                    items.extend(v)
                    elif isinstance(data, list):
                        items = data
                    if items:
                        for v in items:
                            if not isinstance(v, dict):
                                continue
                            name = v.get('name')
                            if not name:
                                continue
                            type_str = v.get('type', '') or ''
                            size = v.get('size', 0)
                            if isinstance(size, str):
                                m = re.search(r'(\d+)', size)
                                size = int(m.group(1)) if m else 0
                            if not size:
                                m = re.search(r'\[(\d+)\]', str(type_str))
                                if m:
                                    size = int(m.group(1))
                            layout[name] = {'size': int(size) if size else 0, 'type': type_str}
                        if layout:
                            self._layout_cache[addr] = layout
                            return layout
                except json.JSONDecodeError:
                    pass
            raw = self._execute_radare2_command('afvd')
            if raw:
                for line in raw.split('\n'):
                    m = re.match(r'\s*var\s+([A-Za-z_]\w*)\s+(.+?)\s+@\s+', line)
                    if m:
                        name = m.group(1)
                        type_str = m.group(2).strip()
                        size = 0
                        tm = re.search(r'\[(\d+)\]', type_str)
                        if tm:
                            size = int(tm.group(1))
                        layout[name] = {'size': size, 'type': type_str}
        except Exception as e:
            logger.debug(f"Failed to get stack layout of {addr}: {e}")
        self._layout_cache[addr] = layout
        return layout
    def _get_decompiled_ast(self, addr: str) -> Optional[Dict]:
        try:
            self._execute_radare2_command(f's {addr}')
            for cmd in ('pdgj', 'pddj', 'pdcj'):
                raw = self._execute_radare2_command(cmd, timeout=45)
                if not raw or not raw.strip():
                    continue
                lowered = raw.strip().lower()
                if 'command not found' in lowered or 'unknown command' in lowered:
                    continue
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(data, dict) and any(
                    k in data for k in ('code', 'ops', 'nodes', 'instructions', 'functions')
                ):
                    return data
                if isinstance(data, list) and data:
                    return {'ops': data}
        except Exception:
            pass
        return None
    def _get_decompiled_code(self, addr: str) -> Tuple[str, str]:
        try:
            self._execute_radare2_command(f's {addr}')
            for decompiler in self._decompiler_chain:
                code = self._execute_radare2_command(decompiler, timeout=45)
                if code and len(code.strip()) > 5:
                    lowered = code.lower()
                    if 'command not found' in lowered or 'unknown command' in lowered:
                        continue
                    return code, decompiler
            return "", "none"
        except Exception as e:
            logger.error(f"Error decompiling {addr}: {e}")
            return "", "error"
    def _get_decompiled_code_and_ast(self, addr: str):
        ast = self._get_decompiled_ast(addr)
        code, decompiler_used = self._get_decompiled_code(addr)
        return code, ast, decompiler_used
    def _normalize_aflj_function(self, f: Dict) -> Dict:
        """Fill the function address from alternate fields used by older r2."""
        if not isinstance(f, dict):
            return f
        if f.get('addr') is None:
            for field in ('offset', 'vaddr', 'paddr', 'rva', 'minbound'):
                value = f.get(field)
                if value is not None:
                    f['addr'] = value
                    break
        return f
    def _get_functions(self) -> List[Dict]:
        if self._functions_cache is not None:
            return self._functions_cache
        if getattr(self, 'profile', {}).get('language') == 'dotnet':
            try:
                managed = parse_dotnet_assembly(self.binary_path)
            except DotNetParseError as e:
                self._managed_analysis = {'error': str(e)}
                logger.warning(
                    f".NET metadata parsing failed; falling back to native functions: {e}")
            else:
                if managed is not None:
                    self._managed_analysis = managed
                    functions = managed.get('functions') or []
                    self._managed_methods_by_addr = {
                        self._normalize_addr(fn.get('addr')): fn
                        for fn in functions if fn.get('addr')
                    }
                    self._managed_entry_addr = (
                        self._normalize_addr(
                            (managed.get('entrypoint') or {}).get('addr'))
                        if managed.get('entrypoint') else None
                    )
                    logger.info(
                        ".NET metadata: "
                        f"{managed.get('analyzed_method_count', 0)}/"
                        f"{managed.get('method_count', 0)} methods, "
                        f"{managed.get('decoded_method_bodies', 0)} CIL bodies, "
                        f"entry={((managed.get('entrypoint') or {}).get('name') or 'none')}"
                    )
                    if functions:
                        self._functions_cache = functions
                        return functions
                    logger.warning(
                        ".NET metadata contained no methods; falling back to native functions")
        try:
            self._ensure_aaaa()
            functions_json = self._execute_radare2_command('aflj')
            if functions_json:
                try:
                    functions = json.loads(functions_json)
                    if isinstance(functions, list):
                        functions = [
                            self._normalize_aflj_function(function)
                            for function in functions
                        ]
                        n_with_addr = sum(
                            1 for function in functions
                            if isinstance(function, dict)
                            and function.get('addr') is not None
                        )
                        logger.info(
                            f"aflj: {len(functions)} functions, "
                            f"{n_with_addr} with addr "
                            f"(normalized from offset/vaddr if needed)")
                        self._functions_cache = functions
                        return functions
                except json.JSONDecodeError:
                    pass
            self._functions_cache = []
            return []
        except Exception as e:
            logger.error(f"Error getting functions: {e}")
            self._functions_cache = []
            return []
    def _get_function_metrics(self, addr: str) -> Dict:
        try:
            self._execute_radare2_command(f's {addr}')
            info_raw = self._execute_radare2_command('afij')
            if not info_raw:
                return {}
            info_list = json.loads(info_raw)
            if isinstance(info_list, list) and info_list:
                return info_list[0]
        except Exception:
            pass
        return {}
    def _get_disasm_ops(self, addr: str) -> List[Dict]:
        """Return list of disassembled instructions for a function. Cached."""
        cache = getattr(self, '_disasm_cache', None)
        if cache is None:
            self._disasm_cache = {}
            cache = self._disasm_cache
        norm = self._normalize_addr(addr) or str(addr)
        if norm in cache:
            return cache[norm]
        managed_func = getattr(self, '_managed_methods_by_addr', {}).get(norm)
        if managed_func is not None:
            ops = []
            for instruction in managed_func.get('cil_instructions', []):
                ops.append({
                    'addr': f"IL_{instruction['offset']:04X}",
                    'disasm': instruction.get('line', ''),
                    'bytes': instruction.get('bytes', ''),
                    'type': 'cil',
                    'jump': None,
                    'comment': '',
                })
            cache[norm] = ops
            return ops
        try:
            self._execute_radare2_command(f's {norm}')
            raw = self._execute_radare2_command('pdfj', timeout=30)
            if not raw or not raw.strip():
                cache[norm] = []
                return []
            data = json.loads(raw)
        except Exception:
            cache[norm] = []
            return []
        ops = data.get('ops', []) if isinstance(data, dict) else []
        out = []
        for op in ops:
            if not isinstance(op, dict):
                continue
            out.append({
                'addr': op.get('addr', 0),
                'disasm': op.get('disasm', ''),
                'bytes': op.get('bytes', ''),
                'type': op.get('type', ''),
                'jump': op.get('jump'),
                'comment': op.get('comment', ''),
            })
        cache[norm] = out
        return out
    def _parse_function_code(self, code: str) -> List[str]:
        if not code:
            return []
        return [l.strip() for l in code.split('\n')
                if l.strip() and not l.strip().startswith(';')]
    def _get_decompiler_calls(self, addr: str) -> Dict[str, Set[str]]:
        if addr in self._decompiler_calls_cache:
            return self._decompiler_calls_cache[addr]
        result: Dict[str, Set[str]] = {}
        for d in self._decompiler_chain:
            if d == 'pdf':
                continue
            try:
                self._execute_radare2_command(f's {addr}')
                code = self._execute_radare2_command(d, timeout=45)
                if not code or len(code.strip()) < 5:
                    continue
                if 'command not found' in code.lower():
                    continue
                calls = set()
                for cname, _ in self._extract_calls_from_line(code):
                    calls.add(cname.lower())
                result[d] = calls
            except Exception:
                continue
        self._decompiler_calls_cache[addr] = result
        return result
    def _cross_decompiler_agreement(self, addr: str, sink_name: str) -> Tuple[int, List[str]]:
        dec_calls = self._get_decompiler_calls(addr)
        if not dec_calls:
            return 0, []
        sink_lower = sink_name.lower()
        matching = [d for d, calls in dec_calls.items() if sink_lower in calls]
        return len(matching), matching
    def _build_call_graph(self) -> Dict[str, Dict[str, Set[str]]]:
        graph = {'forward': defaultdict(set), 'reverse': defaultdict(set)}
        try:
            functions = self._get_functions() or []
        except Exception as e:
            logger.debug(f"get_functions failed: {e}")
            return {'forward': {}, 'reverse': {}}
        if (getattr(self, 'profile', {}).get('language') == 'dotnet'
                and getattr(self, '_managed_analysis', None)
                and not self._managed_analysis.get('error')):
            for function in functions:
                src = self._normalize_addr(function.get('addr'))
                if not src:
                    continue
                for target in function.get('call_targets', []):
                    dst = self._normalize_addr(target)
                    if dst and dst != src:
                        graph['forward'][src].add(dst)
                        graph['reverse'][dst].add(src)
            n_edges = sum(len(targets) for targets in graph['forward'].values())
            logger.info(f"Managed CIL call graph: {n_edges} edges")
            return {
                'forward': dict(graph['forward']),
                'reverse': dict(graph['reverse']),
            }
        n_from_agcj = 0
        n_from_callrefs = 0
        n_from_pdf = 0
        try:
            raw = self._execute_radare2_command('agCj', timeout=60)
            if (raw and raw.strip()
                    and not raw.strip().startswith('ERROR')
                    and 'Invalid' not in raw[:80]):
                data = json.loads(raw)
                edges = data.get('edges', []) if isinstance(data, dict) else []
                for edge in edges:
                    if not isinstance(edge, dict):
                        continue
                    frm = self._normalize_addr(edge.get('from') or edge.get('src'))
                    to = self._normalize_addr(edge.get('to') or edge.get('dst'))
                    if frm and to and frm != to:
                        graph['forward'][frm].add(to)
                        graph['reverse'][to].add(frm)
                        n_from_agcj += 1
        except Exception as e:
            logger.debug(f"agCj failed: {e}")
        if not graph['forward']:
            for f in functions[:500]:
                if not isinstance(f, dict):
                    continue
                src = self._normalize_addr(f.get('addr'))
                if not src:
                    continue
                callrefs = f.get('callrefs') or []
                for ref in callrefs:
                    if not isinstance(ref, dict):
                        continue
                    dst = self._normalize_addr(ref.get('addr'))
                    if dst and dst != src:
                        graph['forward'][src].add(dst)
                        graph['reverse'][dst].add(src)
                        n_from_callrefs += 1
        if not graph['forward']:
            for f in functions[:200]:
                if not isinstance(f, dict):
                    continue
                src = self._normalize_addr(f.get('addr'))
                if not src:
                    continue
                try:
                    raw = self._execute_radare2_command(
                        f'pdfj @ {src}', timeout=15)
                    if not raw:
                        continue
                    data = json.loads(raw)
                except Exception:
                    continue
                ops = data.get('ops', []) if isinstance(data, dict) else []
                for op in ops:
                    if not isinstance(op, dict):
                        continue
                    op_type = str(op.get('type') or '').lower()
                    disasm_lower = str(op.get('disasm') or '').lower().lstrip()
                    is_call = (
                        op_type in ('call', 'ucall', 'rcall', 'icall')
                        or disasm_lower.startswith(('call ', 'call\t'))
                    )
                    if not is_call:
                        continue
                    jump = op.get('jump')
                    if not jump:
                        continue
                    dst = self._normalize_addr(jump)
                    if dst and dst != src:
                        graph['forward'][src].add(dst)
                        graph['reverse'][dst].add(src)
                        n_from_pdf += 1
        n_edges = sum(len(v) for v in graph['forward'].values())
        logger.info(
            f"Call graph: {n_edges} edges "
            f"(agCj={n_from_agcj}, callrefs={n_from_callrefs}, pdfj={n_from_pdf})"
        )
        if n_edges == 0 and len(functions) > 5:
            logger.warning(
                f"Call graph empty with {len(functions)} functions. "
                f"Possible causes:\n"
                f"  • r2 older than 4.5 (check `r2 -v`; install >= 5.0)\n"
                f"  • `aaaa` timed out (retry with more time)\n"
                f"  • binary heavily obfuscated / unpacked at runtime\n"
                f"  • all three fallbacks failed (agCj/callrefs/pdfj)"
            )
        return {'forward': dict(graph['forward']),
                'reverse': dict(graph['reverse'])}
    def _compute_reachability(self, functions: List[Dict]) -> Set[str]:
            if (getattr(self, 'profile', {}).get('language') == 'dotnet'
                    and getattr(self, '_managed_analysis', None)
                    and not self._managed_analysis.get('error')):
                entry = getattr(self, '_managed_entry_addr', None)
                if entry:
                    self._analysis_entry_addr = entry
                    reachable = {entry}
                    queue = deque([entry])
                    while queue:
                        current = queue.popleft()
                        for target in self._call_graph['forward'].get(current, set()):
                            if target not in reachable:
                                reachable.add(target)
                                queue.append(target)
                    self._entry_nodes = {entry}
                    logger.info(
                        f"Managed entry point: "
                        f"{(self._managed_analysis.get('entrypoint') or {}).get('name')} "
                        f"@ {entry}; {len(reachable)} method-body addresses reachable")
                    return reachable
                self._analysis_entry_addr = None
                self._entry_nodes = set()
                all_methods = {
                    self._normalize_addr(function.get('addr'))
                    for function in functions if function.get('addr')
                }
                logger.warning(
                    ".NET assembly has no managed entry method; "
                    "treating methods as library entry points")
                return all_methods
            entries = set()
            pe_entry_addr: Optional[str] = None
            by_name: Dict[str, str] = {}
            for f in functions:
                n = f.get('name')
                a = self._normalize_addr(f.get('addr'))
                if n and a:
                    by_name[n] = a
            entry_re = re.compile(
                r'^(?:sym\.|dbg\.|imp\.|fcn\.|reloc\.)?'
                r'(main|_start|start|WinMain|wmain|entry0?|entry|init)$',
                re.IGNORECASE)
            for fname, faddr in by_name.items():
                if entry_re.match(fname):
                    entries.add(faddr)
            # Entry points via iej — first one is the real PE entry
            try:
                raw = self._execute_radare2_command('iej')
                if raw:
                    entries_json = json.loads(raw)
                    if isinstance(entries_json, list):
                        for e in entries_json:
                            if isinstance(e, dict):
                                v = e.get('vaddr') or e.get('paddr')
                                norm = self._normalize_addr(v)
                                if norm:
                                    entries.add(norm)
                                    if pe_entry_addr is None:
                                        pe_entry_addr = norm
            except Exception:
                pass
            try:
                raw = self._execute_radare2_command('iEj')
                if raw:
                    exps = json.loads(raw)
                    if isinstance(exps, list):
                        for e in exps:
                            if isinstance(e, dict):
                                v = e.get('vaddr') or e.get('addr')
                                norm = self._normalize_addr(v)
                                if norm:
                                    entries.add(norm)
            except Exception:
                pass
            # Store PE entry (may be None for exotic binaries)
            if pe_entry_addr:
                self._pe_entry_addr = pe_entry_addr
            edges_count = sum(len(v) for v in self._call_graph['forward'].values())
            n_funcs = len([f for f in functions if f.get('addr')])
            if not entries:
                logger.warning("No entry point recognized; assuming all reachable")
                self._entry_nodes = set()
                return {self._normalize_addr(f.get('addr')) for f in functions
                        if f.get('addr')}
            if edges_count == 0 and n_funcs > 5:
                logger.warning(
                    f"Empty call graph ({n_funcs} functions, 0 edges); "
                    f"assuming all reachable")
                self._entry_nodes = set()
                return {self._normalize_addr(f.get('addr')) for f in functions
                        if f.get('addr')}
            reachable = set(entries)
            queue = deque(entries)
            while queue:
                cur = queue.popleft()
                for nxt in self._call_graph['forward'].get(cur, set()):
                    if nxt not in reachable:
                        reachable.add(nxt)
                        queue.append(nxt)
            self._entry_nodes = entries
            return reachable
    def _compute_paths_to_entry(self, max_depth: int = 15
                                ) -> Dict[str, Tuple[int, List[str]]]:
        """BFS from the PE entry point -> (distance, shortest_path) per function.
        Only the PE entry (from iej) is a root. Exports, TLS callbacks, and
        CRT mains are ordinary nodes — otherwise PlayGame/WinMain would show
        up as '0 hops'.
        """
        if not self._call_graph:
            return {}
        pe_entry = (getattr(self, '_analysis_entry_addr', None)
                    or getattr(self, '_pe_entry_addr', None))
        if pe_entry:
            roots = {pe_entry}
        else:
            # Fallback: roots = nodes with no incoming edges (natural entries)
            reverse = self._call_graph.get('reverse', {})
            all_nodes = set(self._call_graph.get('forward', {}).keys())
            for target in reverse:
                all_nodes.add(target)
            roots = {n for n in all_nodes if not reverse.get(n)}
            if not roots:
                return {}
        forward = self._call_graph.get('forward', {})
        result: Dict[str, Tuple[int, List[str]]] = {}
        queue: deque = deque()
        for root in roots:
            result[root] = (0, [root])
            queue.append((root, 0, [root]))
        while queue:
            addr, depth, path_list = queue.popleft()
            if depth >= max_depth:
                continue
            for nxt in forward.get(addr, set()):
                if nxt in result:
                    continue
                new_path = path_list + [nxt]
                result[nxt] = (depth + 1, new_path)
                queue.append((nxt, depth + 1, new_path))
        return result
    def _get_sections(self) -> List[Dict]:
        if getattr(self, '_sections_cache', None) is not None:
            return self._sections_cache
        try:
            raw = self._execute_radare2_command('iSj')
            data = json.loads(raw) if raw else []
            self._sections_cache = data if isinstance(data, list) else []
            return self._sections_cache
        except Exception:
            self._sections_cache = []
            return []
    def _get_entrypoint(self) -> Optional[int]:
        try:
            raw = self._execute_radare2_command('iej')
            if raw:
                data = json.loads(raw)
                if isinstance(data, list) and data:
                    e = data[0]
                    v = e.get('vaddr') or e.get('paddr')
                    if v is not None:
                        return int(v) if isinstance(v, int) else int(str(v), 16)
        except Exception:
            pass
        return None
    def _search_hex_pattern(self, hexstr: str, max_hits: int = 3) -> List[int]:
        try:
            res = self._execute_radare2_command(f'/x {hexstr}')
            addrs = []
            for line in (res or '').split('\n'):
                m = re.search(r'0x[0-9a-fA-F]+', line)
                if m:
                    try:
                        addrs.append(int(m.group(0), 16))
                    except ValueError:
                        pass
                    if len(addrs) >= max_hits:
                        break
            return addrs
        except Exception:
            return []
    def _get_imports_and_exports(self) -> Dict:
        try:
            imports = self._execute_radare2_command('ii')
            exports = self._execute_radare2_command('iE')
            return {
                'imports': imports.split('\n') if imports else [],
                'exports': exports.split('\n') if exports else []
            }
        except Exception as e:
            logger.error(f"Imports/exports error: {e}")
            return {'imports': [], 'exports': []}
    def _get_binary_info(self) -> Dict:
        try:
            return {
                'name': os.path.basename(self.binary_path),
                'path': self.binary_path,
                'size': self._execute_radare2_command('is'),
                'architecture': self._execute_radare2_command('iI'),
                'info': self._execute_radare2_command('i'),
            }
        except Exception as e:
            return {'error': str(e)}
    def _emulate_function(self, addr, register_setup=None, memory_setup=None,
                          max_steps=2000, dump_at=None, dump_size: int = 64) -> Dict:
        result = {
            'success': False, 'registers': {}, 'memory_dump': None,
            'steps': 0, 'error': None, 'addr': str(addr),
        }
        original_memory: Dict[str, bytes] = {}
        try:
            addr_hex = self._normalize_addr(addr) or str(addr)
            self._execute_radare2_command(f's {addr_hex}')
            self._execute_radare2_command('aei')
            self._execute_radare2_command('aeim')
            self._execute_radare2_command('aeip')
            if register_setup:
                for reg, val in register_setup.items():
                    if isinstance(val, int):
                        val = hex(val)
                    self._execute_radare2_command(f'dr {reg}={val}')
            if memory_setup:
                for mem_addr, data in memory_setup.items():
                    if isinstance(data, str):
                        data_bytes = data.encode('utf-8', errors='ignore')
                    elif isinstance(data, bytes):
                        data_bytes = data
                    else:
                        continue
                    if not data_bytes:
                        continue
                    try:
                        if isinstance(mem_addr, str) and mem_addr.lower().startswith('0x'):
                            maddr_int = int(mem_addr, 16)
                        elif isinstance(mem_addr, int):
                            maddr_int = mem_addr
                        else:
                            maddr_int = int(str(mem_addr), 0)
                        orig = self._read_bytes_at(maddr_int, len(data_bytes))
                        if orig:
                            original_memory[str(mem_addr)] = orig
                    except Exception:
                        pass
                    self._execute_radare2_command(
                        f'wx {data_bytes.hex()} @ {mem_addr}')
            self._execute_radare2_command(f'aes {max_steps}')
            result['steps'] = max_steps
            dr_out = self._execute_radare2_command('dr')
            for line in (dr_out or '').split('\n'):
                if '=' not in line:
                    continue
                k, v = line.split('=', 1)
                k = k.strip()
                v = v.strip()
                if not k:
                    continue
                result['registers'][k] = v
            if dump_at:
                target = (result['registers'].get(dump_at)
                          if dump_at in result['registers'] else dump_at)
                if target:
                    try:
                        n = max(16, int(dump_size))
                        raw = self._execute_radare2_command(f'p8 {n} @ {target}')
                        hexs = re.sub(r'[^0-9a-fA-F]', '', raw or '')
                        if len(hexs) % 2:
                            hexs = hexs[:-1]
                        result['memory_dump'] = hexs
                    except Exception:
                        pass
            result['success'] = True
        except Exception as e:
            result['error'] = str(e)
        finally:
            for mem_addr, orig in original_memory.items():
                try:
                    self._execute_radare2_command(f'wx {orig.hex()} @ {mem_addr}')
                except Exception:
                    pass
        return result
    def _get_section_for_addr(self, addr: int) -> Optional[Dict]:
        for sec in self._get_sections():
            vaddr = sec.get('vaddr', 0)
            vsize = sec.get('vsize', 0) or sec.get('size', 0)
            if not (isinstance(vaddr, int) and isinstance(vsize, int)):
                continue
            if vaddr <= addr < vaddr + vsize:
                perm = (sec.get('perm', '') or '').lower()
                return {
                    'name': sec.get('name', '?'),
                    'perm': perm,
                    'exec': 'x' in perm,
                    'write': 'w' in perm,
                }
        return None
    def _read_bytes_at(self, vaddr: int, size: int, cap: int = 4096) -> bytes:
        if size <= 0:
            return b''
        n = min(size, cap)
        try:
            raw = self._execute_radare2_command(f'p8 {n} @ {vaddr}')
            hexs = re.sub(r'[^0-9a-fA-F]', '', raw or '')
            if len(hexs) % 2:
                hexs = hexs[:-1]
            return bytes.fromhex(hexs)
        except Exception:
            return b''
    def _sample_section_bytes(self, vaddr: int, size: int, chunk: int = 1024) -> bytes:
        if size <= 0:
            return b''
        if size <= chunk * 3:
            return self._read_bytes_at(vaddr, size, size)
        return (self._read_bytes_at(vaddr, chunk) +
                self._read_bytes_at(vaddr + size // 2, chunk) +
                self._read_bytes_at(vaddr + size - chunk, chunk))
    def _compute_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        freq: Dict[int, int] = defaultdict(int)
        for b in data:
            freq[b] += 1
        total = len(data)
        ent = 0.0
        for c in freq.values():
            p = c / total
            ent -= p * math.log2(p)
        return ent

