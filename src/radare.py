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
import os as _os
import threading


class R2Timeout(Exception):
    """A radare2 command exceeded its watchdog timeout."""


def _env_float(name: str, default: float) -> float:
    try:
        return float(_os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)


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
                    ['-2', '-N', '-e', 'bin.cache=true',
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
                            f"(relocation-aware disassembly, reliable call graph on PE) "
                            f"may be missing. Installing r2 >= 5.0 from source "
                            f"is strongly recommended. "
                            f"See docs/INSTALL.md."
                        )
            except ImportError:
                logger.warning("r2pipe not installed; using internal r2mini")
                import r2mini
                self.r2 = r2mini.open(
                    self.binary_path,
                    ['-2', '-e', 'bin.cache=true'])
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
        self._disasm_cache = {}
        self._decompile_cache = {}
    def _ensure_aaaa(self):
        if getattr(self, '_aaaa_done', False):
            return
        try:
            self._execute_radare2_command('aaaa')
            self._aaaa_done = True
        except Exception:
            pass
    # Commands that legitimately run for minutes on big binaries.
    _R2_HEAVY_PREFIXES = ('aa', 'agC', 'af ', 'afr', 'aflm', 'aF', 'izz')
    _R2_DECOMPILE_PREFIXES = ('pdg', 'pdd', 'pdc')

    def _r2_timeout_for(self, command: str, timeout) -> float:
        """Resolve the watchdog timeout for a command.

        An explicit `timeout` argument wins. Otherwise tiers apply:
        analysis (aaaa, agCj...) -> RPDA_R2_LONG_TIMEOUT (default 3600s),
        decompilation (pdg*)     -> RPDA_R2_DECOMPILE_TIMEOUT (default 120s),
        everything else          -> RPDA_R2_TIMEOUT (default 60s).
        """
        if timeout:
            return float(timeout)
        cmd = (command or '').lstrip()
        if cmd.startswith(self._R2_DECOMPILE_PREFIXES):
            return _env_float('RPDA_R2_DECOMPILE_TIMEOUT', 120)
        if cmd.startswith(self._R2_HEAVY_PREFIXES):
            return _env_float('RPDA_R2_LONG_TIMEOUT', 3600)
        return _env_float('RPDA_R2_TIMEOUT', 60)

    def _r2_cmd_with_timeout(self, command: str, timeout: float) -> str:
        """Run r2.cmd with a watchdog that kills a hung r2 process.

        r2pipe's cmd() blocks forever when r2 hangs (typically pdg on a
        pathological function). A timer kills the subprocess, which unblocks
        the read; the caller then reconnects.
        """
        r2 = self.r2
        fired = threading.Event()

        def _kill():
            fired.set()
            proc = getattr(r2, 'process', None)
            try:
                if proc is not None:
                    proc.kill()
            except Exception:
                pass

        timer = threading.Timer(timeout, _kill)
        timer.daemon = True
        timer.start()
        try:
            out = r2.cmd(command)
        except Exception:
            if fired.is_set():
                raise R2Timeout(f"{command!r} exceeded {timeout:.0f}s")
            raise
        finally:
            timer.cancel()
        if fired.is_set():
            raise R2Timeout(f"{command!r} exceeded {timeout:.0f}s")
        return out

    def _execute_radare2_command(self, command: str,
                                 timeout: Optional[float] = None) -> str:
        # `izzj` is requested by 5+ stages and is the slowest listing on big
        # binaries; the string table never changes, so serve it from cache.
        if command == 'izzj':
            cached = self.__dict__.get('_izzj_cache')
            if cached is not None:
                return cached
        elif command == 'is':
            cached = self.__dict__.get('_is_cache')
            if cached is not None:
                return cached
        out = self._execute_radare2_command_uncached(command, timeout)
        if out:
            if command == 'izzj':
                self._izzj_cache = out
            elif command == 'is':
                self._is_cache = out
        return out

    def _execute_radare2_command_uncached(self, command: str,
                                          timeout: Optional[float] = None) -> str:
        limit = self._r2_timeout_for(command, timeout)
        try:
            if self.r2 is None:
                self._connect_to_radare2()
            return self._r2_cmd_with_timeout(command, limit)
        except R2Timeout as e:
            # Do NOT retry: the same command would hang again.
            self._r2_timeouts = getattr(self, '_r2_timeouts', 0) + 1
            logger.warning(f"r2 timeout ({e}); restarting r2 "
                           f"(timeouts so far: {self._r2_timeouts})")
            try:
                self._reconnect_r2()
            except Exception as e2:
                logger.error(f"Reconnect after timeout failed: {e2}")
            return ""
        except Exception as e:
            logger.warning(f"r2 command '{command}' failed: {e}; attempting reconnect")
            try:
                self._reconnect_r2()
                if self.r2 is not None:
                    return self._r2_cmd_with_timeout(command, limit)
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
            if not has_nsis and re.search(
                    r'\bnullsoft install system\b|\bnullsoft\b.*\bnsis\b|nsis error', tl):
                has_nsis = True
            if not has_go and ('go build id' in tl
                               or 'runtime.gopanic' in tl
                               or 'runtime.main' in tl):
                has_go = True
            if not has_rust and (re.search(r'rustc[ /-]\d|/rustc/[0-9a-f]{8}', tl)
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
        try:
            available = self._execute_radare2_command('LD')
        except Exception:
            available = ""
        names = set()
        for line in available.splitlines():
            tokens = re.findall(r'(?<![A-Za-z0-9_])(pdg|pdd|pdc)(?![A-Za-z0-9_])', line, re.I)
            names.update(token.lower() for token in tokens)
        chain = [name for name in ('pdg', 'pdd', 'pdc') if name in names]
        if 'pdg' not in names:
            logger.warning(
                "r2ghidra (pdg) is not available; install it with "
                "'r2pm -ci r2ghidra' to enable Ghidra decompilation.")
        if 'pdc' not in chain:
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
        self._last_ast_decompiler = None
        try:
            for cmd in ('pdgj', 'pddj', 'pdcj'):
                raw = self._execute_radare2_command(f'{cmd} @ {addr}')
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
                    self._last_ast_decompiler = cmd[:-1]
                    return data
                if isinstance(data, list) and data:
                    self._last_ast_decompiler = cmd[:-1]
                    return {'ops': data}
        except Exception:
            pass
        return None
    def _get_decompiled_code(self, addr: str) -> Tuple[str, str]:
        cache = self.__dict__.setdefault('_decompile_cache', {})
        key = self._normalize_addr(addr) or str(addr)
        if key in cache:
            return cache[key]
        try:
            for decompiler in self._decompiler_chain:
                code = self._execute_radare2_command(f'{decompiler} @ {addr}')
                if code and len(code.strip()) > 5:
                    lowered = code.lower()
                    if 'command not found' in lowered or 'unknown command' in lowered:
                        continue
                    cache[key] = (code, decompiler)
                    return code, decompiler
            cache[key] = ("", "none")
            return cache[key]
        except Exception as e:
            logger.error(f"Error decompiling {addr}: {e}")
            return "", "error"
    def _get_decompiled_code_and_ast(self, addr: str):
        """Decompile ONCE. pdgj already carries the C text in its 'code'
        field, so a second pdg pass is only needed when the AST came from a
        different decompiler than the preferred one."""
        key = self._normalize_addr(addr) or str(addr)
        cache = self.__dict__.setdefault('_decompile_cache', {})
        ast = self._get_decompiled_ast(addr)
        used = getattr(self, '_last_ast_decompiler', None)
        chain = self._decompiler_chain or []
        if (isinstance(ast, dict) and isinstance(ast.get('code'), str)
                and len(ast['code'].strip()) > 5
                and used and chain and used == chain[0]):
            cache[key] = (ast['code'], used)
            return ast['code'], ast, used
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
                managed = parse_dotnet_assembly(
                    self.binary_path,
                    max_methods=getattr(self, 'dotnet_max_methods', 10000))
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
                cached = self.__dict__.get('_decompile_cache', {}).get(
                    self._normalize_addr(addr) or str(addr))
                if cached and cached[1] == d and cached[0]:
                    code = cached[0]   # reuse the primary pass
                else:
                    code = self._execute_radare2_command(f'{d} @ {addr}')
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
    def _build_call_graph(self) -> Dict[str, Any]:
        graph = {'forward': defaultdict(set), 'reverse': defaultdict(set)}
        edge_sources: Dict[Tuple[str, str], Dict[str, float]] = defaultdict(dict)
        build_info = {
            'strategy': 'radare2',
            'strategies_attempted': ['agCj'],
            'callrefs_functions_examined': 0,
            'pdfj_functions_examined': 0,
            'fallback_limits': {'callrefs': 500, 'pdfj': 200},
        }

        def add_edge(src: str, dst: str, source: str,
                     confidence: float) -> bool:
            if not src or not dst or src == dst:
                return False
            graph['forward'][src].add(dst)
            graph['reverse'][dst].add(src)
            is_new_source = source not in edge_sources[(src, dst)]
            edge_sources[(src, dst)][source] = confidence
            return is_new_source

        def edge_evidence() -> List[Dict]:
            return [
                {
                    'caller': src,
                    'callee': dst,
                    'sources': [
                        {'name': source, 'confidence': confidence}
                        for source, confidence in sorted(sources.items())
                    ],
                }
                for (src, dst), sources in sorted(edge_sources.items())
            ]

        try:
            functions = self._get_functions() or []
        except Exception as e:
            logger.debug(f"get_functions failed: {e}")
            return {
                'forward': {}, 'reverse': {}, 'edge_evidence': [],
                'build_info': build_info,
            }
        if (getattr(self, 'profile', {}).get('language') == 'dotnet'
                and getattr(self, '_managed_analysis', None)
                and not self._managed_analysis.get('error')):
            build_info['strategy'] = 'managed_cil'
            build_info['strategies_attempted'] = ['cil_call_targets']
            for function in functions:
                src = self._normalize_addr(function.get('addr'))
                if not src:
                    continue
                for target in function.get('call_targets', []):
                    dst = self._normalize_addr(target)
                    if dst and dst != src:
                        add_edge(src, dst, 'cil_call_token', 0.99)
            n_edges = sum(len(targets) for targets in graph['forward'].values())
            logger.info(f"Managed CIL call graph: {n_edges} edges")
            return {
                'forward': dict(graph['forward']),
                'reverse': dict(graph['reverse']),
                'edge_evidence': edge_evidence(),
                'build_info': build_info,
            }
        n_from_agcj = 0
        n_from_callrefs = 0
        n_from_pdf = 0
        try:
            raw = self._execute_radare2_command('agCj')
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
                        n_from_agcj += add_edge(
                            frm, to, 'radare2_agCj', 0.90)
        except Exception as e:
            logger.debug(f"agCj failed: {e}")
        if not graph['forward']:
            build_info['strategies_attempted'].append('aflj_callrefs')
            callref_functions = functions[:500]
            build_info['callrefs_functions_examined'] = len(callref_functions)
            for f in callref_functions:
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
                        n_from_callrefs += add_edge(
                            src, dst, 'aflj_callrefs', 0.85)
        if not graph['forward']:
            build_info['strategies_attempted'].append('radare2_pdfj')
            pdf_functions = functions[:200]
            build_info['pdfj_functions_examined'] = len(pdf_functions)
            for f in pdf_functions:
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
                        n_from_pdf += add_edge(
                            src, dst, 'radare2_pdfj_call', 0.80)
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
        return {
            'forward': dict(graph['forward']),
            'reverse': dict(graph['reverse']),
            'edge_evidence': edge_evidence(),
            'build_info': build_info,
        }
    def _add_address_taken_edges(self, functions: List[Dict]) -> Dict:
        """Add low-confidence edges for functions whose address is taken (callbacks, WndProc,
        thread routines, vtables). Code references become caller->target edges; pointers found
        in data sections become extra reachability roots (`_indirect_roots`)."""
        from . import addrtaken as AT
        info = {'refs': 0, 'edges': 0, 'data_roots': 0}
        self._indirect_roots = {}
        self._indirect_edges = []
        if getattr(self, 'profile', {}).get('language') == 'dotnet':
            return info
        try:
            with open(self.binary_path, 'rb') as fh:
                data = fh.read(256 << 20)
        except OSError:
            return info
        layout = AT.parse_pe_layout(data)
        if not layout:
            return info
        sizes: Dict[int, int] = {}
        for f in functions:
            a = self._normalize_addr(f.get('addr'))
            try:
                ai = int(a, 16) if a else None
            except ValueError:
                ai = None
            if ai is not None:
                sizes[ai] = int(f.get('size') or f.get('realsz') or 0)
        if not sizes:
            return info
        ordered = sorted(sizes)
        intervals = []
        for i, st in enumerate(ordered):
            end = st + sizes[st] if sizes[st] else (ordered[i + 1] if i + 1 < len(ordered) else st + 1)
            intervals.append((st, end))
        refs = AT.find_address_taken(data, ordered, layout)
        edges, roots = AT.classify(refs, intervals)
        info['refs'] = len(refs)
        forward = self._call_graph.setdefault('forward', {})
        reverse = self._call_graph.setdefault('reverse', {})
        evidence = self._call_graph.setdefault('edge_evidence', [])
        existing = {(e.get('caller'), e.get('callee')): e for e in evidence}
        for caller, target, kind in edges:
            c, t = hex(caller), hex(target)
            if t in forward.get(c, set()):
                key = (c, t)
                if key in existing:
                    existing[key]['sources'].append({'name': 'address_taken', 'confidence': 0.30})
                continue
            forward.setdefault(c, set()).add(t)
            reverse.setdefault(t, set()).add(c)
            evidence.append({'caller': c, 'callee': t,
                             'sources': [{'name': 'address_taken', 'confidence': 0.30}]})
            self._indirect_edges.append({'caller': c, 'callee': t, 'kind': kind})
        info['edges'] = len(self._indirect_edges)
        self._indirect_roots = {hex(t): k for t, k in roots.items()}
        info['data_roots'] = len(self._indirect_roots)
        return info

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
                self._reachability_method = 'managed_call_graph'
                self._reachability_fallback = None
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
            self._reachability_method = 'all_managed_methods'
            self._reachability_fallback = 'no_managed_entrypoint'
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
        # Eixo A: if _resolve_winmain already set an analysis entry
        # (WinMain/DllMain), add it as an additional BFS root.
        analysis_root = getattr(self, '_analysis_entry_addr', None)
        if analysis_root:
            entries.add(analysis_root)
        edges_count = sum(len(v) for v in self._call_graph['forward'].values())
        n_funcs = len([f for f in functions if f.get('addr')])
        if not entries:
            logger.warning("No entry point recognized; assuming all reachable")
            self._entry_nodes = set()
            self._reachability_method = 'all_functions_fallback'
            self._reachability_fallback = 'no_entrypoint_detected'
            return {self._normalize_addr(f.get('addr')) for f in functions
                    if f.get('addr')}
        if edges_count == 0 and n_funcs > 5:
            logger.warning(
                f"Empty call graph ({n_funcs} functions, 0 edges); "
                f"assuming all reachable")
            self._entry_nodes = set()
            self._reachability_method = 'all_functions_fallback'
            self._reachability_fallback = 'empty_call_graph'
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
        # callbacks stored in data tables (vtables, handler tables, WNDCLASS in .data): low-confidence roots
        indirect = getattr(self, '_indirect_roots', {}) or {}
        added = 0
        for root in indirect:
            if root not in reachable:
                reachable.add(root)
                queue.append(root)
                added += 1
        while queue:
            cur = queue.popleft()
            for nxt in self._call_graph['forward'].get(cur, set()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)
        self._indirect_roots_added = added
        self._entry_nodes = entries
        self._reachability_method = 'call_graph_bfs'
        self._reachability_fallback = None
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
    # ------------------------------------------------------------------
    # Onda 17 — Delivery 1: Eixo A (entry chain) + Eixo F (origin)
    # ------------------------------------------------------------------
    def _get_entrypoint_hex(self) -> Optional[str]:
        """Return the PE entry point as a normalized hex string."""
        try:
            ep = self._get_entrypoint()
            if ep is not None:
                return hex(ep) if isinstance(ep, int) else str(ep)
        except Exception:
            pass
        return None
    def _get_function_name(self, addr) -> Optional[str]:
        """Look up a function name from _functions_cache by address."""
        if not self._functions_cache:
            return None
        target = self._normalize_addr(addr)
        if not target:
            return None
        idx = self.__dict__.get('_fn_name_index')
        if idx is None or idx[0] is not self._functions_cache \
                or idx[1] != len(self._functions_cache):
            table = {}
            for f in self._functions_cache:
                if isinstance(f, dict):
                    key = self._normalize_addr(f.get('addr'))
                    if key and key not in table:
                        table[key] = f.get('name')
            idx = (self._functions_cache, len(self._functions_cache), table)
            self._fn_name_index = idx
        return idx[2].get(target)
    def _shortest_path(self, src, dst, max_depth: int = 12) -> List[str]:
        """BFS shortest path in the call graph. Returns [] if unreachable."""
        if not self._call_graph:
            return []
        src_n = self._normalize_addr(src)
        dst_n = self._normalize_addr(dst)
        if not src_n or not dst_n:
            return []
        if src_n == dst_n:
            return [src_n]
        forward = self._call_graph.get('forward', {})
        queue: deque = deque([(src_n, [src_n])])
        visited = {src_n}
        while queue:
            cur, path = queue.popleft()
            if len(path) > max_depth:
                continue
            for nxt in forward.get(cur, set()):
                if nxt == dst_n:
                    return path + [nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, path + [nxt]))
        return []
    def _heuristic_winmain(self, pe_entry, max_depth: int = 8) -> Optional[str]:
        """Follow CRT/main_thunk/WinMain startup chain for stripped binaries."""
        if not self._call_graph or not pe_entry:
            return None
        forward = self._call_graph.get('forward', {})
        reverse = self._call_graph.get('reverse', {})
        pe_norm = self._normalize_addr(pe_entry)
        if not pe_norm:
            return None
        cur = pe_norm

        crt_skip_re = re.compile(
            r'^(?:__scrt_|__crt_|__security_|_initterm|invoke_main|'
            r'__scrt_invoke_main|__mingw_|__gcc_|_start$|'
            r'maincrtstartup|wmaincrtstartup|'
            r'winmaincrtstartup|wwinmaincrtstartup)',
            re.IGNORECASE)
        winmain_names = frozenset({'winmain', 'wwinmain', 'main', 'wmain'})
        winmain_hint_apis = (
            'registerclassexw', 'registerclassexa',
            'registerclassw', 'registerclassa',
            'createwindowexw', 'createwindowexa',
            'getcommandlinew', 'getcommandlinea',
            'commandlinetoargvw', 'commandlinetoargva',
            'getmessagew', 'getmessagea',
        )

        def _has_winmain_hints(addr: str) -> bool:
            try:
                ops = self._get_disasm_ops(addr)
            except Exception:
                return False
            for op in ops or []:
                disasm = (op.get('disasm') or '').lower()
                if any(hint in disasm for hint in winmain_hint_apis):
                    return True
            return False

        visited = {cur}
        last_non_crt: Optional[str] = None

        for hop in range(1, max_depth + 1):
            nexts = forward.get(cur, set())
            if not nexts:
                break
            candidates = []
            for nxt in nexts:
                n_norm = self._normalize_addr(nxt)
                if not n_norm or n_norm in visited:
                    continue
                candidates.append((len(reverse.get(n_norm, set())), n_norm))
            if not candidates:
                break
            candidates.sort(key=lambda item: item[0])
            cur = candidates[0][1]
            visited.add(cur)

            cur_name = (self._get_function_name(cur) or '')
            cur_short = cur_name.split('.')[-1].lower() if cur_name else ''
            is_synthesized = (
                not cur_short
                or cur_short[0].isdigit()
                or cur_short.startswith(('fcn.', 'loc.', 'sym.fcn')))

            if cur_short in winmain_names:
                logger.info(
                    f"Heuristic walk: matched '{cur_short}' at hop {hop}")
                return cur

            if not crt_skip_re.match(cur_short):
                last_non_crt = cur
                if _has_winmain_hints(cur) and hop >= 2:
                    return cur
                if not is_synthesized:
                    return cur
                if hop >= 3:
                    try:
                        metrics = self._get_function_metrics(cur)
                    except Exception:
                        metrics = {}
                    cc = metrics.get('cc', 0) or 0
                    nargs = metrics.get('nargs', 0) or 0
                    if cc >= 3 and nargs >= 2:
                        return cur
                    if hop >= 4:
                        return cur

        if last_non_crt:
            logger.info("Heuristic walk: fallback to last non-CRT")
        return last_non_crt
    def _resolve_winmain(self, is_dll: bool = False) -> Dict:
        """Resolve the application or DLL entry point via the startup chain."""
        result = {
            'chain': [],
            'winmain_addr': None,
            'kind': 'unknown',
            'resolution': {
                'method': 'unresolved',
                'confidence': 0.0,
                'evidence': [],
            },
        }
        funcs = self._get_functions() or []
        by_short: Dict[str, str] = {}
        for f in funcs:
            n = f.get('name') or ''
            short = n.split('.')[-1].lower()
            addr = self._normalize_addr(f.get('addr'))
            if short and addr and short not in by_short:
                by_short[short] = addr

        if not is_dll:
            try:
                info_raw = self._execute_radare2_command('iIj')
                info = json.loads(info_raw) if info_raw else {}
                inner = info.get('info') if isinstance(info, dict) and isinstance(info.get('info'), dict) else info
                bintype = str(inner.get('bintype') or '').lower()
                binclass = str(inner.get('class') or '').lower()
                if 'dll' in bintype or 'dll' in binclass:
                    is_dll = True
            except Exception:
                pass

        app_entry = None
        kind = 'unknown'
        if is_dll:
            for cand in ('dllmain', '_dllmain', 'dllentrypoint'):
                if cand in by_short:
                    app_entry = by_short[cand]
                    kind = 'dll'
                    break
            if not app_entry:
                kind = 'dll_unknown'
        else:
            for cand in ('winmain', 'wwinmain', 'main', 'wmain'):
                if cand in by_short:
                    app_entry = by_short[cand]
                    kind = 'msvc'
                    if '__mingw' in ' '.join(by_short.keys()):
                        kind = 'mingw'
                    break
            if not app_entry:
                pe_entry = self._pe_entry_addr or self._get_entrypoint_hex()
                if pe_entry:
                    app_entry = self._heuristic_winmain(pe_entry)
                    if app_entry:
                        kind = 'heuristic'

        pe_entry = self._pe_entry_addr or self._get_entrypoint_hex()
        chain: List[Dict] = []
        resolution_confidence = {
            'msvc': 0.90,
            'mingw': 0.90,
            'dll': 0.85,
            'heuristic': 0.45,
            'dll_unknown': 0.0,
            'unknown': 0.0,
        }.get(kind, 0.0)
        resolution_evidence = (
            ['recognized application entry symbol']
            if kind in ('msvc', 'mingw', 'dll')
            else ['entry selected by startup-chain heuristic']
            if kind == 'heuristic' else []
        )
        edge_evidence = {
            (edge.get('caller'), edge.get('callee')): edge.get('sources', [])
            for edge in self._call_graph.get('edge_evidence', [])
        }
        if pe_entry and app_entry:
            path = self._shortest_path(pe_entry, app_entry)
            for i, a in enumerate(path):
                nm = self._get_function_name(a) or a
                if i == 0:
                    role = 'entry'
                elif i == len(path) - 1:
                    role = 'dll_entry' if kind == 'dll' else 'app_entry'
                else:
                    short = (nm.split('.')[-1] or '').lower()
                    role = ENTRY_CHAIN_SYMBOLS.get(short, 'intermediate')
                incoming_evidence = []
                if i > 0:
                    incoming_evidence = edge_evidence.get(
                        (path[i - 1], a), [])
                chain.append({
                    'addr': a,
                    'name': nm,
                    'role': role,
                    'hop': i,
                    'incoming_call_evidence': incoming_evidence,
                })
        if chain:
            logger.info(
                f"Entry chain: {len(chain)} hops ({kind}); "
                f"app_entry="
                f"{(self._get_function_name(app_entry) or app_entry) if app_entry else 'none'}")
        result['chain'] = chain
        result['winmain_addr'] = app_entry
        result['kind'] = kind
        result['resolution'] = {
            'method': kind,
            'confidence': resolution_confidence,
            'evidence': resolution_evidence,
            'chain_complete': bool(chain and chain[-1].get('addr') == app_entry),
            'target_identified': kind in ('msvc', 'mingw', 'dll'),
        }
        return result
    def _classify_function_origin(self, func_name: str, func_addr: str,
                                  complexity: int = 0,
                                  is_entry_chain: bool = False,
                                  hop_from_entry: Optional[int] = None,
                                  call_count: int = 0,
                                  is_hub: bool = False,
                                  mode: str = 'fast') -> Dict:
        """Return {origin, confidence, evidence, framework_name, all_scores}."""
        name = (func_name or '').split('.')[-1]
        name_lower = name.lower()
        cc = complexity or 0
        # FAST: first match wins (crt > framework > library > app > unknown)
        if mode == 'fast':
            for pat in CRT_NAME_PATTERNS:
                if re.search(pat, name_lower, re.IGNORECASE):
                    return {'origin': 'crt', 'confidence': 0.85,
                            'evidence': [f"CRT name: {pat}"],
                            'framework_name': None, 'all_scores': None}
            for fw, pats in FRAMEWORK_PATTERNS.items():
                for pat in pats:
                    if re.search(pat, name, re.IGNORECASE):
                        return {'origin': 'framework', 'confidence': 0.85,
                                'evidence': [f"{fw}: {pat}"],
                                'framework_name': fw, 'all_scores': None}
            if is_hub or call_count >= ORIGIN_HUB_CALLERS_STRONG:
                conf = (0.65 if call_count >= ORIGIN_HUB_CALLERS_STRONG
                        else 0.55)
                return {'origin': 'framework', 'confidence': conf,
                        'evidence': [f"hub function ({call_count} callers)"],
                        'framework_name': 'generic_hub', 'all_scores': None}
            if call_count >= ORIGIN_HUB_CALLERS:
                return {'origin': 'framework', 'confidence': 0.45,
                        'evidence': [f"high reuse ({call_count} callers)"],
                        'framework_name': 'generic_hub', 'all_scores': None}
            for lib, pats in LIBRARY_PATTERNS.items():
                for pat in pats:
                    if re.search(pat, name, re.IGNORECASE):
                        return {'origin': 'library', 'confidence': 0.75,
                                'evidence': [f"{lib}: {pat}"],
                                'framework_name': None, 'all_scores': None}
            if is_entry_chain:
                return {'origin': 'app', 'confidence': 0.9,
                        'evidence': ["in entry chain"],
                        'framework_name': None, 'all_scores': None}
            if hop_from_entry is not None and hop_from_entry <= 3:
                return {'origin': 'app', 'confidence': 0.65,
                        'evidence': [f"{hop_from_entry} hops from entry"],
                        'framework_name': None, 'all_scores': None}
            if call_count <= 2 and cc >= 5:
                return {'origin': 'app', 'confidence': 0.55,
                        'evidence': [f"leaf (callers={call_count}, cc={cc})"],
                        'framework_name': None, 'all_scores': None}
            return {'origin': 'unknown', 'confidence': 0.3,
                    'evidence': ["no strong pattern"],
                    'framework_name': None, 'all_scores': None}
        # DEEP: evaluate all scores and rank
        scores = {'crt': 0.0, 'framework': 0.0, 'library': 0.0,
                  'app': 0.0, 'unknown': 0.1}
        evid = {k: [] for k in scores}
        fw_name = None
        for pat in CRT_NAME_PATTERNS:
            if re.search(pat, name_lower, re.IGNORECASE):
                scores['crt'] += 0.8
                evid['crt'].append(f"CRT name: {pat}")
                break
        for fw, pats in FRAMEWORK_PATTERNS.items():
            for pat in pats:
                if re.search(pat, name, re.IGNORECASE):
                    scores['framework'] += 0.7
                    evid['framework'].append(f"{fw}: {pat}")
                    if fw_name is None:
                        fw_name = fw
                    break
        for lib, pats in LIBRARY_PATTERNS.items():
            for pat in pats:
                if re.search(pat, name, re.IGNORECASE):
                    scores['library'] += 0.65
                    evid['library'].append(f"{lib}: {pat}")
                    break
        if is_hub or call_count >= ORIGIN_HUB_CALLERS_STRONG:
            scores['framework'] += 0.55
            evid['framework'].append(f"hub ({call_count} callers)")
        elif call_count >= ORIGIN_HUB_CALLERS:
            scores['framework'] += 0.35
            evid['framework'].append(f"reused ({call_count} callers)")
        if is_entry_chain:
            scores['app'] += 0.9
            evid['app'].append("in entry chain")
        if hop_from_entry is not None and 0 < hop_from_entry <= 3:
            scores['app'] += 0.3
            evid['app'].append(f"{hop_from_entry} hops")
        if call_count <= 2 and cc >= 5:
            scores['app'] += 0.35
            evid['app'].append(f"leaf (cc={cc})")
        if cc > 15:
            scores['app'] += 0.1
            evid['app'].append(f"high cc={cc}")
        ranked = sorted(
            [(o, s) for o, s in scores.items() if o != 'unknown'],
            key=lambda x: (-x[1], ORIGIN_PRIORITY_FAST.index(x[0])))
        if ranked and ranked[0][1] > 0:
            best_o, best_s = ranked[0]
            return {
                'origin': best_o,
                'confidence': round(min(1.0, best_s), 2),
                'evidence': evid[best_o][:3],
                'framework_name': fw_name if best_o == 'framework' else None,
                'all_scores': {o: round(s, 2) for o, s in ranked},
            }
        return {'origin': 'unknown', 'confidence': 0.1,
                'evidence': evid['unknown'][:3],
                'framework_name': None,
                'all_scores': {o: round(s, 2) for o, s in scores.items() if s > 0}}
    def _build_framework_summary(self, analyzed_functions) -> Dict:
        """Aggregate origin counts into a summary."""
        counts = {'crt': 0, 'framework': 0, 'library': 0, 'app': 0, 'unknown': 0}
        frameworks: Dict[str, int] = defaultdict(int)
        for fa in analyzed_functions or []:
            origin = getattr(fa, 'origin', 'unknown') or 'unknown'
            counts[origin] = counts.get(origin, 0) + 1
            if origin == 'framework':
                fw = getattr(fa, 'framework_name', None)
                if fw:
                    frameworks[fw] += 1
        top = sorted(frameworks.items(), key=lambda x: -x[1])[:5]
        return {
            'counts': counts,
            'total': sum(counts.values()),
            'top_frameworks': [{'name': n, 'count': c} for n, c in top],
            'app_function_count': counts.get('app', 0),
        }
    def _build_secondary_reverse_map(
            self, analyzed_functions) -> Dict[str, Set[str]]:
        """Build reverse callers from decompiled code_lines."""
        self._secondary_call_edges = []
        name_to_addr: Dict[str, str] = {}
        for fa in analyzed_functions or []:
            addr = self._normalize_addr(getattr(fa, 'address', None))
            if not addr:
                continue
            name = getattr(fa, 'name', '') or ''
            if name:
                name_to_addr[name] = addr
                short = name.split('.')[-1]
                if short and short not in name_to_addr:
                    name_to_addr[short] = addr

        call_re = re.compile(r'\b([A-Za-z_][\w.]*)\s*\(')
        ignore_names = frozenset({
            'if', 'while', 'for', 'switch', 'return', 'sizeof', 'do',
            'else', 'case', 'goto', 'break', 'continue',
        })
        reverse: Dict[str, Set[str]] = defaultdict(set)
        for fa in analyzed_functions or []:
            src = self._normalize_addr(getattr(fa, 'address', None))
            if not src:
                continue
            for line in (getattr(fa, 'code_lines', None) or []):
                for match in call_re.finditer(line):
                    callee_name = match.group(1)
                    if callee_name.lower() in ignore_names:
                        continue
                    callee = (
                        name_to_addr.get(callee_name)
                        or name_to_addr.get(callee_name.split('.')[-1])
                    )
                    if callee and callee != src:
                        reverse[callee].add(src)
                        self._secondary_call_edges.append({
                            'caller': src,
                            'callee': callee,
                        })
        return dict(reverse)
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
                # Was `is` (full symbol dump: megabytes on 18k-function binaries).
                'size': (os.path.getsize(self.binary_path)
                         if os.path.exists(self.binary_path) else 0),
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

