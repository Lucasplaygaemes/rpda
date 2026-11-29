"""Vulnerability detection: semantic analysis, classification by language/framework, taint, sinks, and memory usage."""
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
from .models import *
from .models import _normalize_to_dict
class VulnerabilityMixin:
    @staticmethod
    def _strip_decompiler_comments(code_lines: List[str]) -> List[str]:
        """Mask C-style comments while preserving line positions and strings."""
        cleaned = []
        in_block_comment = False
        for line in code_lines:
            output = []
            quote = None
            escaped = False
            i = 0
            while i < len(line):
                if in_block_comment:
                    if line.startswith('*/', i):
                        output.extend('  ')
                        in_block_comment = False
                        i += 2
                    else:
                        output.append(' ')
                        i += 1
                    continue
                char = line[i]
                if quote:
                    output.append(char)
                    if escaped:
                        escaped = False
                    elif char == '\\':
                        escaped = True
                    elif char == quote:
                        quote = None
                    i += 1
                    continue
                if char in ('"', "'"):
                    quote = char
                    output.append(char)
                    i += 1
                elif line.startswith('//', i):
                    output.extend(' ' * (len(line) - i))
                    break
                elif line.startswith('/*', i):
                    output.extend('  ')
                    in_block_comment = True
                    i += 2
                else:
                    output.append(char)
                    i += 1
            cleaned.append(''.join(output))
        return cleaned

    def _classify_call(self, call_name: str, full_line: str) -> Tuple[Optional[str], float]:
        """Classify a call semantically. Returns (category, confidence_delta)."""
        if not call_name:
            return None, 0.0
        c = call_name.lower().strip()
        line_l = (full_line or '').lower()
        lang = self.profile.get('language', 'c') if getattr(self, 'profile', None) else 'c'
        
        if lang == 'dotnet':
            # CIL disassembly writes `System.IO.File::ReadAllText` and
            # `callvirt ...::Start`; the patterns below expect `file.read`.
            line_l = line_l.replace('::', '.').replace('/', '.')
            is_serial = 'serialport' in line_l or 'serial port' in line_l
            if is_serial and c in (
                    'open', 'close', 'read', 'write', 'readline', 'writeline',
                    'readbyte', 'writebyte', 'discardinbuffer', 'discardoutbuffer',
                    'basein', 'baseout'):
                return 'SERIAL_IO', -0.6
            if re.search(
                r'\b(file|filestream|streamreader|streamwriter|textreader'
                r'|textwriter|binaryreader|binarywriter)\.', line_l):
                return 'FILE_IO', -0.5
            if re.search(r'\bstream\.', line_l) and c in (
                    'write', 'read', 'copyto', 'close', 'flush', 'seek',
                    'setlength', 'beginread', 'beginwrite'):
                return 'FILE_IO', -0.4
            if re.search(r'\b(ini|inifile|config|registry|regkey)\b', line_l) and c in (
                    'read', 'write', 'readstring', 'writestring', 'readinteger',
                    'writeinteger', 'getvalue', 'setvalue', 'deletevalue',
                    'getstring', 'setstring'):
                return 'FILE_IO', -0.4
            if 'console.' in line_l and c in (
                    'write', 'writeline', 'read', 'readline', 'writeerror'):
                return 'CONSOLE_IO', -0.6
            if 'process.start' in line_l or 'processstartinfo' in line_l:
                return 'PROCESS_EXEC', +0.15
            if any(k in line_l for k in (
                    'assembly.load', 'assembly.loadfrom', 'assembly.loadfile')):
                return 'DYNAMIC_LOAD', +0.25
            if 'reflection.' in line_l and c in (
                    'invoke', 'invokemember', 'getmethod', 'gettype'):
                return 'DYNAMIC_LOAD', +0.20
            return None, 0.0
        if lang == 'go':
            if 'exec.command' in line_l or (c == 'command' and 'exec' in line_l):
                return 'PROCESS_EXEC', +0.20
            if ('os.open' in line_l or 'os.openfile' in line_l
                    or 'ioutil.readfile' in line_l or 'os.readfile' in line_l):
                return 'FILE_IO', -0.4
            if 'os.remove' in line_l or 'os.removeall' in line_l:
                return 'FILE_IO', -0.2
            return None, 0.0
        if lang == 'rust':
            if 'command::new' in line_l or 'process::command' in line_l:
                return 'PROCESS_EXEC', +0.20
            if ('fs::read' in line_l or 'fs::write' in line_l
                    or 'fs::remove' in line_l):
                return 'FILE_IO', -0.4
            return None, 0.0
        if c in (
                'system', 'popen', 'exec', 'execve', 'execl', 'execv',
                'execvp', 'execlp'):
            return 'SHELL_EXEC', +0.10
        if c in ('strcpy', 'strcat', 'gets', 'sprintf', 'vsprintf', 'memcpy',
                 'scanf', 'sscanf', 'alloca'):
            return 'MEMORY_UNSAFE', +0.10
        if c in ('open', 'openat', 'open64', 'creat', 'fopen', 'freopen',
                 'read', 'write', 'fread', 'fwrite', 'fclose', 'close',
                 'remove', 'unlink', 'rename', 'mkdir', 'rmdir', 'chmod',
                 'chown', 'stat', 'fstat', 'lstat'):
            return 'FILE_IO', -0.45
        if c in ('malloc', 'calloc', 'realloc', 'free'):
            return 'MEMORY_ALLOC', -0.40
        if c in ('socket', 'connect', 'bind', 'listen', 'accept',
                 'send', 'recv', 'sendto', 'recvfrom'):
            return 'NETWORK_IO', -0.35
        if c in ('printf', 'fprintf', 'puts', 'putchar', 'fputs', 'cout'):
            return 'CONSOLE_IO', -0.30
        return None, 0.0
    def _is_benign_category(self, category: Optional[str]) -> bool:
        if getattr(self, 'include_suppressed', False):
            return False
        return category in BENIGN_CALL_CATEGORIES
    def _note_suppression(self, category: str, function_name: str,
                          line_no: int, snippet: str):
        self._suppressed_count += 1
        if len(self._suppressed_log) < 200:
            self._suppressed_log.append({
                'function': function_name,
                'line': line_no,
                'category': category,
                'snippet': snippet[:160],
                'reason': f'benign capacity ({category})',
            })
    def _scan_benign_capacity_calls(self, analyzed_functions: List['FunctionAnalysis']):
        for fa in analyzed_functions:
            if not fa.code_lines:
                continue
            for i, line in enumerate(fa.code_lines):
                for call_name, _args in self._extract_calls_from_line(line):
                    if call_name.lower() not in LEGACY_DANGEROUS_CALLS:
                        continue
                    category, _delta = self._classify_call(call_name, line)
                    if self._is_benign_category(category):
                        self._note_suppression(
                            category, fa.name, i + 1, line)
    def _scan_interesting_strings(self) -> List[Dict]:
        findings = []
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            strings = []
        if not isinstance(strings, list):
            strings = []
        managed_string_refs: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        managed = getattr(self, '_managed_analysis', {}) or {}
        existing_texts = {
            item.get('string') for item in strings if isinstance(item, dict)
        }
        for item in managed.get('strings', []):
            value = item.get('value')
            if not isinstance(value, str) or not value:
                continue
            managed_string_refs[value].append((
                item.get('method', ''),
                item.get('method_addr', ''),
            ))
            if value not in existing_texts:
                strings.append({'string': value, 'managed_only': True})
                existing_texts.add(value)
        exec_ranges: List[Tuple[int, int]] = []
        max_vaddr = 0
        for sec in self._get_sections():
            if not isinstance(sec, dict):
                continue
            v = sec.get('vaddr', 0) or 0
            sz = sec.get('vsize', 0) or sec.get('size', 0) or 0
            if not (isinstance(v, int) and isinstance(sz, int)):
                continue
            max_vaddr = max(max_vaddr, v + sz)
            perm = (sec.get('perm', '') or '').lower()
            if 'x' in perm:
                exec_ranges.append((v, v + sz))
        def _in_exec(addr: int) -> bool:
            for start, end in exec_ranges:
                if start <= addr < end:
                    return True
            return False
        sig_db = getattr(self, 'signatures', None)
        behavioral = sig_db.get_behavioral() if sig_db else {}
        fw = (self.profile or {}).get('framework') or ''
        if fw in INSTALLER_FRAMEWORKS:
            behavioral = {k: v for k, v in behavioral.items()
                          if k not in ('format', 'debug')}
        def _collect_refs(target_vaddr) -> Tuple[List[str], List[str]]:
            """Return (names, addrs) from axtj. Both capped at 5."""
            names: List[str] = []
            addrs: List[str] = []
            try:
                raw_refs = self._execute_radare2_command(f'axtj @ {target_vaddr}')
                refs = json.loads(raw_refs) if raw_refs else []
                if isinstance(refs, list):
                    for r in refs[:5]:
                        nm = r.get('fcn_name') or r.get('name') or r.get('from')
                        addr_raw = r.get('fcn_addr') or r.get('from')
                        if nm:
                            names.append(str(nm))
                        if addr_raw is not None:
                            addr_hex = self._normalize_addr(addr_raw)
                            if addr_hex and addr_hex not in addrs:
                                addrs.append(addr_hex)
            except Exception:
                pass
            return names, addrs
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '')
            if not text or len(text) < 4:
                continue
            vaddr = s.get('vaddr')
            if isinstance(vaddr, int) and max_vaddr and vaddr >= max_vaddr:
                continue
            # Delphi/packers/shellcode keep real strings in executable
            # sections: only drop short ones (likely opcode noise).
            if isinstance(vaddr, int) and _in_exec(vaddr) and len(text) < 8:
                continue
            if not self._is_plausible_string(text):
                continue
            # Noise filters apply only to *behavioral* matches. They used to
            # run first and silently discarded known-malware artifacts whose
            # text happened to contain e.g. "example" or "Assembly".
            noisy = (
                ('%' in text and len(text) < 8)
                or ('%' in text and any(ord(c) > 127 for c in text))
                or bool(re.search(r'(Version|Culture|PublicKeyToken|Assembly)', text))
                or bool(re.search(
                    r'(please|usage:|example|parameter|command.?line|specify)',
                    text, re.IGNORECASE))
            )
            vaddr_h = hex(vaddr) if isinstance(vaddr, int) else vaddr
            managed_refs = managed_string_refs.get(text, [])
            fam_hits = sig_db.match_artifacts(text) if sig_db else []
            if fam_hits:
                refs_names, refs_addrs = (
                    ([], []) if s.get('managed_only') else _collect_refs(vaddr))
                for ref_name, ref_addr in managed_refs:
                    if ref_name and ref_name not in refs_names:
                        refs_names.append(ref_name)
                    if ref_addr and ref_addr not in refs_addrs:
                        refs_addrs.append(ref_addr)
                # NEW: path-to-entry via BFS map
                path_info = None
                path_map = getattr(self, '_path_to_entry', {})
                for ref_addr in refs_addrs:
                    if ref_addr in path_map:
                        distance, path = path_map[ref_addr]
                        path_info = {
                            'distance': distance,
                            'path': path[:10],
                            'via': refs_names[refs_addrs.index(ref_addr)]
                                   if ref_addr in refs_addrs else path[-1],
                        }
                        break
                for m in fam_hits[:3]:
                    mitre = m.get('mitre') or ['T1486']
                    finding = {
                        'kind': 'known_malware',
                        'string': text[:200],
                        'vaddr': vaddr_h,
                        'description': f"Known artifact: {m['family']} ({m['artifact']})",
                        'referenced_by': refs_names,
                        'malware_family': m['family'],
                        'artifact': m['artifact'],
                        'mitre': mitre[0] if isinstance(mitre, list) else mitre,
                        'confidence': m.get('confidence', 'high'),
                    }
                    if path_info:
                        finding['path_to_entry'] = path_info
                    findings.append(finding)
                continue
            if noisy:
                continue
            for kind, spec in behavioral.items():
                matched = False
                for rx in spec.get('regex', []):
                    if rx.search(text):
                        matched = True
                        break
                if not matched:
                    continue
                refs_names, refs_addrs = (
                    ([], []) if s.get('managed_only') else _collect_refs(vaddr))
                for ref_name, ref_addr in managed_refs:
                    if ref_name and ref_name not in refs_names:
                        refs_names.append(ref_name)
                    if ref_addr and ref_addr not in refs_addrs:
                        refs_addrs.append(ref_addr)
                path_info = None
                path_map = getattr(self, '_path_to_entry', {})
                for ref_addr in refs_addrs:
                    if ref_addr in path_map:
                        distance, path = path_map[ref_addr]
                        path_info = {
                            'distance': distance,
                            'path': path[:10],
                        }
                        break
                finding = {
                    'kind': kind,
                    'string': text[:200],
                    'vaddr': vaddr_h,
                    'description': spec.get('description', kind),
                    'referenced_by': refs_names,
                }
                if path_info:
                    finding['path_to_entry'] = path_info
                findings.append(finding)
                break
        # Cap to prevent JSON/report inflation on large binaries; known
        # malware artifacts are kept ahead of generic behavioral strings.
        if len(findings) > 200:
            findings.sort(key=lambda f: f.get('kind') != 'known_malware')
            logger.info(
                f"interesting_strings capped at 200 (had {len(findings)})")
            findings = findings[:200]
        return findings
    @staticmethod
    def _is_plausible_string(text: str) -> bool:
        if not text or len(text) < 4:
            return False
        printable = sum(1 for c in text if 32 <= ord(c) < 127)
        if printable / len(text) < 0.85:
            return False
        alnum = sum(1 for c in text if c.isalnum())
        if alnum / len(text) < 0.25:
            return False
        return True
    def _analyze_sink_semantics(self, sink_name, args, code_lines, line_idx, layout, taint_info):
        notes, delta = [], 0.0
        key = sink_name.lower()
        sem = SINK_SEMANTICS.get(key)
        if not sem:
            return delta, notes
        if not layout:
            notes.append("semantics limited: stack layout unavailable")
        dst_idx = sem.get('dst_arg')
        dst_size, dst_name = None, None
        if dst_idx is not None and dst_idx < len(args):
            dst_expr = args[dst_idx].strip()
            m = re.match(r'^&?\s*\(?\s*(?:[A-Za-z_]\w*\s*\*+\s*)?([A-Za-z_]\w*)', dst_expr)
            if m:
                dst_name = m.group(1)
                if dst_name in layout:
                    dst_size = layout[dst_name].get('size', 0) or None
                    if dst_size:
                        notes.append(f"destination buffer '{dst_name}' has {dst_size} bytes")
        tainted_vars = taint_info.get('tainted_vars', set())
        context_nearby = ' '.join(self._get_context_window(code_lines, line_idx, window=3)).lower()
        if key in ('strcpy', 'strcat'):
            src_idx = sem.get('src_arg', 1)
            if src_idx >= len(args):
                return delta, notes
            src_expr = args[src_idx].strip()
            is_literal = bool(re.match(r'^["\']', src_expr))
            if is_literal:
                lit = src_expr.strip()
                lit_inner = lit[1:-1] if len(lit) >= 2 else lit
                lit_len = len(lit_inner.encode('utf-8', errors='ignore'))
                if dst_size:
                    if lit_len < dst_size:
                        delta -= 0.35
                        notes.append(f"literal origin ({lit_len}B) fits in destination ({dst_size}B)")
                    else:
                        delta += 0.25
                        notes.append(f"literal origin ({lit_len}B) BIGGER than destination ({dst_size}B)")
                else:
                    delta -= 0.15
                    notes.append("origin is a literal string")
            else:
                if self._is_tainted_expression(src_expr, tainted_vars):
                    if dst_size:
                        delta += 0.1
                        notes.append(f"tainted origin in buffer of {dst_size}B")
                if dst_size and any(s in context_nearby for s in ('snprintf', 'strncpy', 'strlcpy')):
                    delta -= 0.2
                    notes.append("sanitizer found nearby")
        elif key in ('sprintf', 'snprintf', 'vsnprintf'):
            fmt_idx = sem.get('fmt_arg', 1 if key == 'sprintf' else 2)
            if fmt_idx >= len(args):
                return delta, notes
            fmt_expr = args[fmt_idx].strip()
            is_lit = bool(re.match(r'^["\']', fmt_expr))
            if not is_lit:
                if self._has_format_specifiers_in_binary():
                    delta += 0.3
                    notes.append(f"{key} with non-literal format; binary contains %n")
                else:
                    delta += 0.15
                    notes.append(f"{key} with non-literal format (potential format string)")
            elif '%n' in fmt_expr:
                delta += 0.4
                notes.append(f"{key} with '%n' literal in format (write-what-where)")
            elif not re.search(r'%[-+ #0]*[0-9.*]*[sdixpu]', fmt_expr):
                delta -= 0.7
                notes.append(f"{key} with pure literal format (no specifiers)")
            else:
                delta -= 0.15
                notes.append(f"{key} with literal format and specifiers, but no %n")
            if key == 'sprintf' and dst_size:
                delta += 0.05
                notes.append(f"sprintf (no limit) in buffer of {dst_size}B")
            elif key in ('snprintf', 'vsnprintf'):
                delta -= 0.1
                notes.append(f"{key} with size limit")
        elif key in ('memcpy', 'memmove'):
            len_idx = sem.get('len_arg', 2)
            len_expr = args[len_idx].strip() if len_idx < len(args) else ''
            is_const = bool(re.match(r'^\d+$', len_expr))
            if is_const and dst_size:
                n = int(len_expr)
                if n <= dst_size:
                    delta -= 0.35
                    notes.append(f"{key} size {n} <= destination {dst_size}")
                else:
                    delta += 0.35
                    notes.append(f"{key} size {n} > destination {dst_size} (direct overflow)")
            elif dst_size and not is_const:
                delta += 0.15
                notes.append(f"{key} with variable size in {dst_size}B buffer")
                if self._is_tainted_expression(len_expr, tainted_vars):
                    delta += 0.1
                    notes.append(f"{key} size is tainted")
        elif key in ('system', 'popen', 'execve'):
            cmd_idx = sem.get('cmd_arg', 0)
            cmd_expr = args[cmd_idx].strip() if cmd_idx < len(args) else ''
            is_lit = bool(re.match(r'^["\']', cmd_expr))
            if is_lit:
                delta -= 0.4
                notes.append(f"{key} with literal command")
            else:
                delta += 0.15
                notes.append(f"{key} with non-literal command")
                if self._is_tainted_expression(cmd_expr, tainted_vars):
                    delta += 0.15
                    notes.append(f"{key} command is tainted")
        elif key in ('open', 'fopen'):
            path_idx = sem.get('path_arg', 0)
            path_expr = args[path_idx].strip() if path_idx < len(args) else ''
            is_lit = bool(re.match(r'^["\']', path_expr))
            if is_lit:
                delta -= 0.3
                notes.append(f"{key} literal path")
            else:
                delta += 0.1
                notes.append(f"{key} non-literal path")
        elif key == 'sqlite3_exec':
            sql_idx = sem.get('sql_arg', 1)
            sql_expr = args[sql_idx].strip() if sql_idx < len(args) else ''
            if not re.match(r'^["\']', sql_expr) and self._is_tainted_expression(sql_expr, tainted_vars):
                delta += 0.2
                notes.append("SQL is tainted")
        return delta, notes
    def _compute_severity(self, vuln_type, confidence, taint_flow):
        base_impact = {
            VulnerabilityType.BUFFER_OVERFLOW: 7.0,
            VulnerabilityType.FORMAT_STRING: 7.5,
            VulnerabilityType.INTEGER_OVERFLOW: 5.0,
            VulnerabilityType.MEMORY_LEAK: 3.0,
            VulnerabilityType.CODE_EXECUTION: 8.0,
            VulnerabilityType.INJECTION: 7.5,
            VulnerabilityType.UNINITIALIZED_VAR: 3.5,
            VulnerabilityType.NULL_POINTER: 4.0,
            VulnerabilityType.PATH_TRAVERSAL: 6.0,
            VulnerabilityType.COMMAND_INJECTION: 8.5,
            VulnerabilityType.XSS: 6.5,
            VulnerabilityType.SQL_INJECTION: 7.0,
            VulnerabilityType.WEAK_CRYPTO: 5.0,
            VulnerabilityType.HARD_CREDENTIALS: 5.5,
            VulnerabilityType.MISCONFIGURATION: 4.0,
            VulnerabilityType.USE_AFTER_FREE: 7.5,
            VulnerabilityType.DOUBLE_FREE: 7.0,
            VulnerabilityType.SHELLCODE: 8.5,
            VulnerabilityType.UNKNOWN: 3.0,
        }
        sev = base_impact.get(vuln_type, 3.0)
        if confidence < 0.5:
            sev *= 0.5
        elif confidence < 0.7:
            sev *= 0.75
        if taint_flow and 'NOT sanitized' in taint_flow:
            sev += 1.5
        m = self.mitigations or {}
        if vuln_type == VulnerabilityType.BUFFER_OVERFLOW:
            if not m.get('canary'):
                sev += 1.0
            if not m.get('pie'):
                sev += 0.5
            if m.get('fortify'):
                sev -= 0.5
        return round(max(0.0, min(10.0, sev)), 1)
    def _init_strings_cache(self):
        if hasattr(self, '_strings_with_n'):
            return
        self._strings_with_n: List[Dict] = []
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
            if isinstance(strings, list):
                for s in strings:
                    if not isinstance(s, dict):
                        continue
                    text = s.get('string', '')
                    if '%n' in text:
                        self._strings_with_n.append({
                            'vaddr': s.get('vaddr'),
                            'string': text[:100],
                        })
        except Exception:
            pass
    def _has_format_specifiers_in_binary(self) -> bool:
        self._init_strings_cache()
        return bool(self._strings_with_n)
    @staticmethod
    def _split_brace_segments(line: str):
        """Split a code line into ('text', s) / ('open',) / ('close',)
        events in source order, ignoring braces inside string/char literals."""
        events, buf, quote, i = [], [], None, 0
        while i < len(line):
            ch = line[i]
            if quote:
                buf.append(ch)
                if ch == '\\' and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 1
                elif ch == quote:
                    quote = None
            elif ch in ('"', "'"):
                quote = ch
                buf.append(ch)
            elif ch in '{}':
                if buf:
                    events.append(('text', ''.join(buf)))
                    buf = []
                events.append(('open',) if ch == '{' else ('close',))
            else:
                buf.append(ch)
            i += 1
        if buf:
            events.append(('text', ''.join(buf)))
        return events

    @staticmethod
    def _free_path_reaches(blocks, free_blk, cur_blk) -> bool:
        """Can control flow from a free() in `free_blk` to code in `cur_blk`?

        The old linear scan treated `if (a) { free(p); } else { use(p); }`
        and `if (x) { free(p); return; } use(p);` as use-after-free."""
        def chain(b):
            out = []
            while b is not None:
                out.append(b)
                b = blocks[b]['parent']
            return out
        cur_chain = chain(cur_blk)
        if free_blk in cur_chain:
            return True                       # still inside (or nested in) it
        if blocks[free_blk]['jump']:
            return False                      # block ends in return/goto/break
        free_anc = set(chain(free_blk))
        for b in cur_chain:                   # use sits in the `else` arm
            if blocks[b]['sibling_of'] in free_anc:
                return False
        return True

    def _detect_memory_safety(self, function_name, code_lines, layout=None):
        if layout is None:
            layout = {}
        vulns = []
        freed = {}          # var -> line number of the free
        freed_blk = {}      # var -> block id of the free
        reassigned = set()
        free_funcs = ('free', 'cfree', 'kfree', 'g_free', 'operator delete')
        blocks = {0: {'parent': None, 'sibling_of': None, 'jump': False}}
        stack = [0]
        last_jump = {0: False}
        pending_else = None
        next_id = 1
        jump_rx = re.compile(r'\b(return|goto|break|continue)\b')

        def analyze(seg, i, line, blk):
            for cname, args in self._extract_calls_from_line(seg):
                if cname.lower() not in free_funcs:
                    continue
                for arg in args:
                    m = re.match(r'^\s*&?\s*\(?\s*(?:[A-Za-z_]\w*\s*\*+\s*)?([A-Za-z_]\w*)', arg)
                    if not m:
                        continue
                    var = m.group(1)
                    if (var in freed and var not in reassigned
                            and self._free_path_reaches(
                                blocks, freed_blk[var], blk)):
                        v = Vulnerability(
                            type=VulnerabilityType.DOUBLE_FREE,
                            function_name=function_name,
                            line_number=i + 1,
                            line_content=line,
                            confidence=0.85,
                            description=f"double-free of '{var}' (first free on line {freed[var]})",
                            remediation="Null the pointer after free(); verify before freeing again",
                            context_notes=[f"first free on line {freed[var]}"],
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulns.append(v)
                    else:
                        freed[var] = i + 1
                        freed_blk[var] = blk
                        reassigned.discard(var)
            for var in list(freed.keys()):
                if re.match(r'^\s*(?:[A-Za-z_]\w*[\s\*]+)?' + re.escape(var) +
                            r'\s*(?:=|\+=|-=|\*=|/=)\s*[^=]', seg):
                    reassigned.add(var)
            for var, freed_line in list(freed.items()):
                if var in reassigned or freed_line == i + 1:
                    continue
                is_refree = False
                for cname, args in self._extract_calls_from_line(seg):
                    if cname.lower() in free_funcs:
                        if any(re.search(r'\b' + re.escape(var) + r'\b', a) for a in args):
                            is_refree = True
                            break
                if is_refree:
                    continue
                if re.search(r'\b' + re.escape(var) + r'\b', seg):
                    if line.strip().startswith(('//', '/*', '*')):
                        continue
                    if not self._free_path_reaches(
                            blocks, freed_blk[var], blk):
                        continue
                    v = Vulnerability(
                        type=VulnerabilityType.USE_AFTER_FREE,
                        function_name=function_name,
                        line_number=i + 1,
                        line_content=line,
                        confidence=0.75,
                        description=f"possible use-after-free of '{var}' (freed on line {freed_line})",
                        remediation="Null the pointer after free() and never use it again",
                        context_notes=[f"freed on line {freed_line}"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                    reassigned.add(var)

        for i, line in enumerate(code_lines):
            for ev in self._split_brace_segments(line):
                if ev[0] == 'open':
                    blocks[next_id] = {'parent': stack[-1],
                                       'sibling_of': pending_else,
                                       'jump': False}
                    last_jump[next_id] = False
                    stack.append(next_id)
                    next_id += 1
                    pending_else = None
                elif ev[0] == 'close':
                    if len(stack) > 1:
                        closed = stack.pop()
                        blocks[closed]['jump'] = last_jump.get(closed, False)
                        pending_else = closed
                else:
                    seg = ev[1]
                    if seg.strip():
                        if pending_else is not None and not re.match(
                                r'^\s*else\b', seg):
                            pending_else = None   # `}` not followed by else
                        last_jump[stack[-1]] = bool(jump_rx.search(seg))
                    analyze(seg, i, line, stack[-1])
        return vulns
    def _extract_function_signature(self, code_lines):
        for line in code_lines[:20]:
            m = re.search(
                r'^\s*([A-Za-z_][\w\s\*]*?)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{?\s*$',
                line)
            if m:
                return m.group(1).strip(), m.group(2), m.group(3).strip()
        return None
    def _extract_calls_from_ast(self, ast: Optional[Dict]) -> List[str]:
        if not ast:
            return []
        calls, seen = [], set()
        def walk(node):
            if isinstance(node, dict):
                for key in ('call', 'callee', 'op', 'fcn_name', 'func', 'target'):
                    value = node.get(key)
                    if isinstance(value, str) and value and value not in seen:
                        if re.fullmatch(r'[A-Za-z_][\w@.]*', value):
                            seen.add(value)
                            calls.append(value)
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
        walk(ast)
        return calls
    def _get_context_window(self, code_lines, index, window=3):
        start = max(0, index - window)
        end = min(len(code_lines), index + window + 1)
        return code_lines[start:end]
    def _extract_function_params(self, code_lines: List[str]) -> List[str]:
        if not code_lines:
            return []
        for line in code_lines[:10]:
            m = re.search(r'([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{?', line)
            if m:
                params_str = m.group(2).strip()
                if not params_str or params_str == 'void':
                    return []
                params = []
                for p in self._split_args(params_str):
                    p = p.strip().rstrip(';')
                    ids = re.findall(r'[A-Za-z_]\w*', p)
                    if ids:
                        params.append(ids[-1])
                return params
        return []
    def _extract_assignments(self, code_lines):
        assignments = []
        pattern = re.compile(
            r'^\s*(?:[A-Za-z_]\w*[\s\*]+)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*'
            r'(?:=|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)\s*(.+?)\s*;?\s*$')
        for line in code_lines:
            m = pattern.match(line)
            if m:
                lhs, rhs = m.group(1), m.group(2).strip()
                if lhs and rhs:
                    assignments.append((lhs, rhs))
        return assignments
    def _extract_assignments_from_ast(self, ast):
        if not ast:
            return []
        assignments = []
        def walk(node):
            if isinstance(node, dict):
                lhs = node.get('lhs') or node.get('left') or node.get('dest')
                rhs = node.get('rhs') or node.get('right') or node.get('src')
                if isinstance(lhs, str) and isinstance(rhs, str):
                    if re.fullmatch(r'[A-Za-z_]\w*', lhs) and rhs:
                        assignments.append((lhs, rhs))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
        walk(ast)
        return assignments
    def _extract_calls_from_line(self, line: str) -> List[Tuple[str, List[str]]]:
        calls = []
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', line):
            name = m.group(1)
            if name in ('if', 'while', 'for', 'switch', 'return', 'sizeof'):
                continue
            before = line[:m.start()]
            if (before.count('"') % 2 == 1) or (before.count("'") % 2 == 1):
                continue
            start = m.end()
            depth, i = 1, start
            while i < len(line) and depth > 0:
                if line[i] == '(':
                    depth += 1
                elif line[i] == ')':
                    depth -= 1
                i += 1
            if depth == 0:
                args_str = line[start:i-1].strip()
                args = [a.strip() for a in self._split_args(args_str)] if args_str else []
                calls.append((name, args))
        return calls
    @staticmethod
    def _split_args(args_str: str) -> List[str]:
        args, current, depth = [], [], 0
        for ch in args_str:
            if ch == '(':
                depth += 1
                current.append(ch)
            elif ch == ')':
                depth -= 1
                current.append(ch)
            elif ch == ',' and depth == 0:
                args.append(''.join(current).strip())
                current = []
            else:
                current.append(ch)
        if current:
            args.append(''.join(current).strip())
        return args
    def _is_tainted_expression(self, expr, tainted_vars):
        for var in tainted_vars:
            if re.search(r'\b' + re.escape(var) + r'\b', expr):
                return True
        return False
    def _is_sanitized_expression(self, expr):
        lowered = expr.lower()
        for s in self.security_rules['sanitizers']:
            if re.search(r'\b' + re.escape(s) + r'\s*\(', lowered):
                return True
        return False
    def _taint_analysis(self, code_lines, ast=None, max_iterations=20):
        assignments = self._extract_assignments_from_ast(ast) if ast else []
        if not assignments:
            assignments = self._extract_assignments(code_lines)
        tainted_vars, sources, sanitized = set(), {}, set()
        for i, line in enumerate(code_lines):
            lowered = line.lower()
            matching_sources = [
                src for src in self.security_rules['taint_sources']
                if src.lower() in lowered
            ]
            if not matching_sources:
                continue
            calls = self._extract_calls_from_line(line)
            call_names = {name.lower() for name, _ in calls}
            matched_source = next(
                (src for src in matching_sources
                 if src.lower().rstrip('(') in call_names),
                max(matching_sources, key=len),
            )
            m = re.match(
                r'^\s*(?:[A-Za-z_]\w*[\s\*]+)?([A-Za-z_]\w*)\s*'
                r'(?:=|\+=|-=|\*=|/=)\s*(.+)$', line)
            if m:
                lhs = m.group(1)
                if lhs not in tainted_vars:
                    tainted_vars.add(lhs)
                    sources[lhs] = (
                        f"source '{matched_source}' (line {i+1})")
                continue

            source_function = matched_source.lower().rstrip('(')
            for name, args in calls:
                if source_function not in name.lower():
                    continue
                call_name = name.lower()
                if call_name in ('recv', 'recvfrom', 'read'):
                    output_arg_indices = {1}
                elif call_name in ('fgets', 'gets', 'fread'):
                    output_arg_indices = {0}
                elif call_name == 'scanf':
                    output_arg_indices = set(range(1, len(args)))
                elif call_name == 'fscanf':
                    output_arg_indices = set(range(2, len(args)))
                else:
                    output_arg_indices = set(range(1, len(args)))
                for idx, arg in enumerate(args):
                    if idx not in output_arg_indices:
                        continue
                    arg_s = arg.strip()
                    if not re.fullmatch(r'&?\s*[A-Za-z_]\w*', arg_s):
                        continue
                    var = arg_s.lstrip('&').strip()
                    if var in tainted_vars:
                        continue
                    tainted_vars.add(var)
                    sources[var] = (
                        f"source '{matched_source}' arg {idx} "
                        f"(line {i+1})")
        for _ in range(max_iterations):
            changed = False
            for lhs, rhs in assignments:
                if lhs in tainted_vars:
                    continue
                if self._is_tainted_expression(rhs, tainted_vars):
                    tainted_vars.add(lhs)
                    for var, origin in sources.items():
                        if re.search(r'\b' + re.escape(var) + r'\b', rhs):
                            sources[lhs] = f"{var} -> {lhs}"
                            break
                    changed = True
            if not changed:
                break
        for line in code_lines:
            for name, args in self._extract_calls_from_line(line):
                if name.lower() in [s.lower() for s in self.security_rules['sanitizers']]:
                    for arg in args:
                        for var in list(tainted_vars):
                            if re.search(r'\b' + re.escape(var) + r'\b', arg):
                                sanitized.add(var)
        return {'tainted_vars': tainted_vars, 'sources': sources,
                'sanitized': sanitized, 'assignments': assignments}
    def _apply_taint_to_confidence(self, base_confidence, sink_name, args, taint_info, notes):
        tainted_vars = taint_info.get('tainted_vars', set())
        sanitized = taint_info.get('sanitized', set())
        sources = taint_info.get('sources', {})
        flow_vars = {
            var for var in tainted_vars
            if var.lower() != sink_name.lower()
        }
        tainted_args = [
            arg for arg in args
            if self._is_tainted_expression(arg, flow_vars)
        ]
        if not tainted_args:
            return base_confidence, None
        all_sanitized = True
        for arg in tainted_args:
            if self._is_sanitized_expression(arg):
                continue
            has_unsanitized = False
            for var in sorted(flow_vars):
                if not re.search(r'\b' + re.escape(var) + r'\b', arg):
                    continue
                if var not in sanitized:
                    has_unsanitized = True
                    break
            if has_unsanitized:
                all_sanitized = False
                break
        if all_sanitized:
            new_conf = max(0.1, base_confidence - 0.25)
            notes.append(f"taint: tainted arg sanitized before '{sink_name}'")
            flow_parts = []
            for arg in tainted_args:
                for var in sorted(flow_vars):
                    if re.search(r'\b' + re.escape(var) + r'\b', arg):
                        flow_parts.append(
                            f"{sources.get(var, '?')} -> {var} -> {sink_name} (sanitized)")
                        break
            return new_conf, ("; ".join(flow_parts) if flow_parts else None)
        new_conf = min(1.0, base_confidence + 0.15)
        notes.append(f"taint: external input reaches '{sink_name}' without sanitization")
        flow_parts = []
        for arg in tainted_args:
            for var in sorted(flow_vars):
                if re.search(r'\b' + re.escape(var) + r'\b', arg):
                    flow_parts.append(
                        f"{sources.get(var, '?')} -> {var} -> {sink_name} (NOT sanitized)")
                    break
        return new_conf, ("; ".join(flow_parts) if flow_parts else None)
    def _calculate_confidence(self, pattern, line, context=None):
        notes = []
        if 'strcpy' in pattern.lower() and 'strcpy' in line.lower():
            base = 0.9
        elif 'sprintf' in pattern.lower() and 'sprintf' in line.lower():
            base = 0.85
        elif 'gets' in pattern.lower() and 'gets' in line.lower():
            base = 0.95
        elif 'system' in pattern.lower() and 'system' in line.lower():
            base = 0.8
        elif 'memcpy' in pattern.lower() and 'memcpy' in line.lower():
            base = 0.8
        elif 'printf' in pattern.lower() and 'printf' in line.lower():
            base = 0.75
        elif 'popen' in pattern.lower() and 'popen' in line.lower():
            base = 0.8
        elif 'open' in pattern.lower() and 'open' in line.lower():
            base = 0.75
        elif 'password' in pattern.lower() and 'password' in line.lower():
            base = 0.9
        else:
            base = 0.5
        if context:
            ctx = ' '.join(context).lower()
            if any(kw.lower() in ctx for kw in self.security_rules['validation_keywords']):
                base = max(0.1, base - 0.3)
                notes.append("validation detected in nearby lines")
            if any(kw.lower() in ctx for kw in self.security_rules['taint_sources']):
                base = min(1.0, base + 0.15)
                notes.append("external input detected near sink")
        return round(base, 2), notes
    def _detect_vulnerabilities_in_code(self, function_name, code_lines, ast=None,
                                        layout=None, func_addr=None):
        if layout is None:
            layout = {}
        vulnerabilities = []
        scan_lines = self._strip_decompiler_comments(code_lines)
        taint_info = self._taint_analysis(scan_lines, ast)
        if func_addr:
            self._taint_map[func_addr] = taint_info
        normalized_lines = [self._normalize_line(l) for l in scan_lines]
        for pname, pinfo in self.vulnerability_patterns.items():
            pattern = pinfo['pattern']
            vtype = pinfo['type']
            description = pinfo['description']
            remediation = pinfo['remediation']
            for i, line in enumerate(normalized_lines):
                if not re.search(pattern, line, re.IGNORECASE):
                    continue
                pattern_clean = re.sub(r'\\[bBAZ]', ' ', pattern)
                found_sink = None
                for call_name, args in self._extract_calls_from_line(scan_lines[i]):
                    if re.search(
                            r'(?<![A-Za-z_])' + re.escape(call_name) + r'(?![A-Za-z_])',
                            pattern_clean, re.IGNORECASE):
                        found_sink = (call_name, args)
                        break
                if pname.lower() == 'memcpy' and not found_sink:
                    continue
                if not found_sink and pname.lower() in LEGACY_DANGEROUS_CALLS:
                    found_sink = (pname, [])
                if found_sink:
                    category, _delta = self._classify_call(
                        found_sink[0], scan_lines[i])
                    if self._is_benign_category(category):
                        self._note_suppression(
                            category, function_name, i + 1, scan_lines[i])
                        continue
                context = self._get_context_window(scan_lines, i)
                confidence, notes = self._calculate_confidence(pattern, line, context)
                flow = None
                sink_call = found_sink
                if sink_call:
                    confidence, flow = self._apply_taint_to_confidence(
                        confidence, sink_call[0], sink_call[1], taint_info, notes)
                    if flow:
                        notes.append(f"data flow: {flow}")
                if sink_call and sink_call[0].lower() in SINK_SEMANTICS:
                    delta, sem_notes = self._analyze_sink_semantics(
                        sink_call[0], sink_call[1], scan_lines, i, layout, taint_info)
                    if delta:
                        confidence = round(max(0.05, min(1.0, confidence + delta)), 2)
                    notes.extend(sem_notes)
                if sink_call and sink_call[0].lower() == 'memcpy':
                    if any(
                            arg.strip() in ('?', '-1', '...', 'unknown', 'invalid')
                            for arg in sink_call[1]):
                        confidence = min(confidence, 0.2)
                        notes.append(
                            "decompiler operands are unresolved; overflow cannot be verified")
                    elif not any('direct overflow' in note for note in notes):
                        confidence = min(confidence, 0.35)
                        notes.append(
                            "memcpy call observed, but no destination-bound comparison proves an overflow")
                v = Vulnerability(
                    type=vtype, function_name=function_name,
                    line_number=i + 1, line_content=scan_lines[i].strip(),
                    confidence=confidence, description=description,
                    remediation=remediation, context_notes=notes,
                    taint_flow=flow,
                )
                v.severity = self._compute_severity(v.type, v.confidence, flow)
                vulnerabilities.append(v)
        if ast:
            for call_name in self._extract_calls_from_ast(ast):
                category, _delta = self._classify_call(call_name, '')
                if self._is_benign_category(category):
                    self._note_suppression(
                        category, function_name, 0, f"(via AST) {call_name}")
                    continue
                matched = False
                for pname, pinfo in self.vulnerability_patterns.items():
                    if re.search(pinfo['pattern'], call_name, re.IGNORECASE):
                        v = Vulnerability(
                            type=pinfo['type'], function_name=function_name,
                            line_number=0, line_content=f"(via AST) call: {call_name}",
                            confidence=0.3 if call_name.lower() == 'memcpy' else 0.85,
                            description=f"{pinfo['description']} (via AST)",
                            remediation=pinfo['remediation'],
                            context_notes=(
                                ["call extracted from AST",
                                 "AST call presence alone does not establish an overflow"]
                                if call_name.lower() == 'memcpy'
                                else ["call extracted from AST"]),
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulnerabilities.append(v)
                        matched = True
                        break
                if not matched and category in ('SHELL_EXEC', 'PROCESS_EXEC'):
                    v = Vulnerability(
                        type=VulnerabilityType.CODE_EXECUTION,
                        function_name=function_name, line_number=0,
                        line_content=f"(via AST) dangerous call: {call_name}",
                        confidence=0.3,
                        description=f"Dangerous call to {call_name} (via AST)",
                        remediation=f"Review usage of {call_name}",
                        context_notes=[
                            "execution API found; no exploitable input flow was established"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulnerabilities.append(v)
        self._check_complexity_and_security_issues(
            function_name, scan_lines, vulnerabilities, taint_info, layout)
        mem_vulns = self._detect_memory_safety(function_name, scan_lines, layout)
        vulnerabilities.extend(mem_vulns)
        leak_vulns = self._detect_memory_leaks(function_name, scan_lines)
        vulnerabilities.extend(leak_vulns)
        loop_vulns = self._detect_copy_loop_overflow(
            function_name, scan_lines, layout, taint_info)
        vulnerabilities.extend(loop_vulns)
        return self._deduplicate_vulnerabilities(vulnerabilities)

    def _detect_memory_leaks(self, function_name, code_lines):
        """Pair each heap allocation with a reachable free() on every path.

        Previous behavior only flagged `alloca` (a stack allocation, which
        cannot leak) as MEMORY_LEAK and never looked at malloc/calloc/
        strdup/new at all, so leaks were effectively never detected. This
        walks the function's linear statement flow (decompiled pseudocode,
        not a real CFG — radare2 does not expose one cheaply per-call) and
        flags an allocation that is: (a) never freed anywhere in the
        function, (b) overwritten by a second allocation into the same
        variable before any free of the first, or (c) followed by a
        `return`/`goto` at the same or lower brace-depth with no free in
        between. This is necessarily a heuristic (the pointer may be
        freed by a callee it is passed to, or stored into a struct/global
        the function does not free itself), so confidence is kept
        moderate and every finding says exactly why it was flagged.
        """
        alloc_funcs = ('malloc', 'calloc', 'realloc', 'strdup', 'wcsdup',
                       '_strdup', 'operator new', 'g_malloc', 'g_strdup')
        free_funcs = ('free', 'cfree', 'kfree', 'g_free', 'operator delete')
        escape_funcs = (  # passing the pointer out/away isn't a leak here
            'free', 'realloc', 'return', 'g_free',
        )
        vulns = []
        # var -> {'line': int, 'depth': int, 'call': str, 'freed': bool,
        #         'escaped': bool}
        allocs: Dict[str, Dict] = {}
        depth = 0
        for i, line in enumerate(code_lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(('//', '/*', '*')):
                depth += line.count('{') - line.count('}')
                continue
            for cname, args in self._extract_calls_from_line(line):
                lc = cname.lower()
                if lc in free_funcs:
                    for arg in args:
                        m = re.match(
                            r'^\s*&?\s*\(?\s*(?:[A-Za-z_]\w*\s*\*+\s*)?'
                            r'([A-Za-z_]\w*)', arg)
                        if m and m.group(1) in allocs:
                            allocs[m.group(1)]['freed'] = True
                    continue
                if lc not in alloc_funcs:
                    continue
                m = re.match(
                    r'^\s*(?:[A-Za-z_][\w\s\*]*?)\s*\*?\s*([A-Za-z_]\w*)\s*=\s*'
                    + re.escape(cname), line)
                if not m:
                    # also matches `var = (type*)malloc(...)`
                    m = re.match(
                        r'^\s*([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?'
                        + re.escape(cname), line)
                if not m:
                    continue
                var = m.group(1)
                prior = allocs.get(var)
                if prior and not prior['freed'] and not prior['escaped']:
                    v = Vulnerability(
                        type=VulnerabilityType.MEMORY_LEAK,
                        function_name=function_name,
                        line_number=i + 1,
                        line_content=line.strip(),
                        confidence=0.55,
                        description=(
                            f"'{var}' reassigned to a new {cname}() result "
                            f"before the allocation from line "
                            f"{prior['line']} was freed"),
                        remediation=(
                            f"free('{var}') (or realloc into a temporary) "
                            "before overwriting the pointer"),
                        context_notes=[
                            f"first allocation on line {prior['line']} "
                            f"via {prior['call']}()"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                allocs[var] = {
                    'line': i + 1, 'depth': depth, 'call': cname,
                    'freed': False, 'escaped': False,
                }
            if re.search(r'^\s*return\b', stripped):
                for var, info in allocs.items():
                    if info['freed'] or info['escaped']:
                        continue
                    # depth is a running brace counter, not a real block
                    # stack, so it can't tell a nested scope from a sibling
                    # one. The common real-world bug is exactly an alloc in
                    # an outer scope with an unfreed return in a nested
                    # `if`, i.e. depth > info['depth'] here — that case
                    # must NOT be skipped. Only hold back when the return
                    # is at a *shallower* depth than the alloc, which means
                    # the alloc's own block already closed (by brace count)
                    # before this point without the var being reachable —
                    # ambiguous, so flag at reduced confidence below.
                    ret_m = re.match(r'^\s*return\s+([A-Za-z_]\w*)', stripped)
                    if ret_m and ret_m.group(1) == var:
                        info['escaped'] = True  # ownership transferred out
                        continue
                    same_scope = depth >= info['depth']
                    v = Vulnerability(
                        type=VulnerabilityType.MEMORY_LEAK,
                        function_name=function_name,
                        line_number=i + 1,
                        line_content=line.strip(),
                        confidence=0.45 if same_scope else 0.3,
                        description=(
                            f"function returns on line {i+1} without "
                            f"freeing '{var}', allocated on line "
                            f"{info['line']} via {info['call']}()"),
                        remediation=(
                            f"free('{var}') on this path, or return it "
                            "to transfer ownership to the caller"),
                        context_notes=[
                            "heuristic: no real CFG available, assumes "
                            "this return is reachable from the allocation "
                            "without an intervening free"
                        ] + ([] if same_scope else [
                            "return is at a shallower brace depth than "
                            "the allocation; verify this path is actually "
                            "reachable from it"]),
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                    info['escaped'] = True  # don't re-flag same var/path
            depth += line.count('{') - line.count('}')
        for var, info in allocs.items():
            if info['freed'] or info['escaped']:
                continue
            v = Vulnerability(
                type=VulnerabilityType.MEMORY_LEAK,
                function_name=function_name,
                line_number=info['line'],
                line_content=code_lines[info['line'] - 1].strip()
                if 0 < info['line'] <= len(code_lines) else '',
                confidence=0.4,
                description=(
                    f"'{var}' allocated via {info['call']}() on line "
                    f"{info['line']} and never freed in this function"),
                remediation=(
                    f"free('{var}') before the function exits, or "
                    "confirm ownership is transferred to a caller/callee"),
                context_notes=[
                    "no free() of this variable found anywhere in the "
                    "function body"],
            )
            v.severity = self._compute_severity(v.type, v.confidence, None)
            vulns.append(v)
        return vulns

    def _detect_copy_loop_overflow(self, function_name, code_lines, layout,
                                    taint_info):
        """Catch hand-rolled copy loops that strcpy/memcpy-based checks miss.

        A huge share of real overflows in decompiled C are not a call to a
        dangerous libc function at all — they're a `for`/`while` loop that
        writes into `buf[i]` where the loop bound comes from the *source*
        length (or an unchecked counter) rather than the destination
        buffer's own size. This walks each loop header, finds its bound
        expression and compares it against the destination array's stack
        size (from `_get_stack_layout`/afvj) when the array is known; when
        the bound is a tainted/attacker-influenced variable instead of a
        constant, that alone is reported at lower confidence.
        """
        if layout is None:
            layout = {}
        tainted_vars = taint_info.get('tainted_vars', set()) if taint_info else set()
        vulns = []
        loop_re = re.compile(
            r'\b(?:for|while)\s*\(.*?([A-Za-z_]\w*)\s*(?:<=|<)\s*'
            r'([A-Za-z_]\w*|\d+)')
        write_re = re.compile(
            r'\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]\s*=')
        for i, line in enumerate(code_lines):
            lm = loop_re.search(line)
            if not lm:
                continue
            idx_var, bound_expr = lm.group(1), lm.group(2)
            window = self._get_context_window(code_lines, i, window=6)
            dest_name, dest_size = None, None
            for wline in window:
                wm = write_re.search(wline)
                if wm and wm.group(2) == idx_var:
                    dest_name = wm.group(1)
                    break
            if dest_name and dest_name in layout:
                dest_size = layout[dest_name].get('size') or None
            bound_is_const = bool(re.fullmatch(r'\d+', bound_expr))
            if dest_size and bound_is_const:
                bound_n = int(bound_expr)
                if bound_n > dest_size:
                    v = Vulnerability(
                        type=VulnerabilityType.BUFFER_OVERFLOW,
                        function_name=function_name,
                        line_number=i + 1,
                        line_content=line.strip(),
                        confidence=0.65,
                        description=(
                            f"copy loop writes up to index {bound_n} into "
                            f"'{dest_name}', which is only {dest_size} "
                            "bytes on the stack"),
                        remediation=(
                            f"bound the loop by sizeof({dest_name}) "
                            f"({dest_size}), not by {bound_expr}"),
                        context_notes=[
                            f"destination '{dest_name}' size from stack "
                            f"layout: {dest_size}",
                            f"loop bound is the constant {bound_n}"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                continue
            if dest_name and not bound_is_const:
                if bound_expr in tainted_vars:
                    conf = 0.5
                    note = (
                        f"loop bound '{bound_expr}' is externally "
                        "tainted input, not the destination's own size")
                elif dest_size:
                    conf = 0.3
                    note = (
                        f"loop bound '{bound_expr}' is a variable, not "
                        f"destination '{dest_name}''s own size "
                        f"({dest_size})")
                else:
                    continue
                v = Vulnerability(
                    type=VulnerabilityType.BUFFER_OVERFLOW,
                    function_name=function_name,
                    line_number=i + 1,
                    line_content=line.strip(),
                    confidence=conf,
                    description=(
                        f"copy loop into '{dest_name}' is bounded by "
                        f"'{bound_expr}', which is not derived from "
                        f"{dest_name}'s own allocated size"),
                    remediation=(
                        f"clamp the loop bound to the actual capacity of "
                        f"'{dest_name}' before writing"),
                    context_notes=[note],
                )
                v.severity = self._compute_severity(v.type, v.confidence, None)
                vulns.append(v)
        return vulns
    def _deduplicate_vulnerabilities(self, vulns):
        best: Dict[Tuple[str, int, VulnerabilityType], Vulnerability] = {}
        for v in vulns:
            key = (v.function_name, v.line_number, v.type)
            if key not in best or v.confidence > best[key].confidence:
                best[key] = v
        return list(best.values())
    def _check_complexity_and_security_issues(self, function_name, code_lines,
                                              vulnerabilities, taint_info=None, layout=None):
        if taint_info is None:
            taint_info = {'tainted_vars': set(), 'sanitized': set(), 'sources': {}}
        if layout is None:
            layout = {}
        for call in self.security_rules['dangerous_calls']:
            for i, line in enumerate(code_lines):
                calls_in_line = [c.lower() for c, _ in self._extract_calls_from_line(line)]
                if call.lower() not in calls_in_line:
                    continue
                category, _delta = self._classify_call(call, line)
                if self._is_benign_category(category):
                    self._note_suppression(
                        category, function_name, i + 1, line)
                    continue
                if category not in ('SHELL_EXEC', 'PROCESS_EXEC'):
                    continue
                context = self._get_context_window(code_lines, i)
                confidence, notes = self._calculate_confidence(call, line, context)
                base = 0.7 if call in ['system', 'exec'] else 0.6
                confidence = max(confidence, base) if confidence >= base - 0.3 else confidence
                flow = None
                sink_call = None
                for call_name, args in self._extract_calls_from_line(line):
                    if call_name.lower() == call.lower():
                        confidence, flow = self._apply_taint_to_confidence(
                            confidence, call_name, args, taint_info, notes)
                        sink_call = (call_name, args)
                        break
                if not sink_call:
                    continue
                if sink_call[0].lower() in SINK_SEMANTICS:
                    delta, sem_notes = self._analyze_sink_semantics(
                        sink_call[0], sink_call[1], code_lines, i, layout, taint_info)
                    if delta:
                        confidence = round(max(0.05, min(1.0, confidence + delta)), 2)
                    notes.extend(sem_notes)
                if not flow:
                    confidence = min(confidence, 0.3)
                    notes.append(
                        "execution API present, but no tainted command flow was established")
                v = Vulnerability(
                    type=VulnerabilityType.CODE_EXECUTION,
                    function_name=function_name, line_number=i + 1,
                    line_content=line, confidence=confidence,
                    description=f"Dangerous function usage: {call}",
                    remediation=f"Avoid direct use of {call}",
                    context_notes=notes, taint_flow=flow,
                )
                v.severity = self._compute_severity(v.type, v.confidence, flow)
                vulnerabilities.append(v)
    def _analyze_function(self, func_info) -> FunctionAnalysis:
        try:
            if func_info.get('managed'):
                return self._analyze_managed_function(func_info)
            func_name = func_info.get('name', 'unknown')
            func_addr = self._normalize_addr(func_info.get('addr', '0x0')) or '0x0'
            if func_name.startswith(('sym.imp.', 'reloc.', 'imp.', 'sym.reloc.')):
                return FunctionAnalysis(
                    name=func_name, address=func_addr,
                    size=func_info.get('size', 0) or 0,
                    complexity=0, vulnerabilities=[], code_lines=[],
                    imports=[], exports=[], basic_blocks=0, calls=[],
                    decompiler_used='n/a', reachable=True, params=[],
                )
            code, ast, decompiler_used = self._get_decompiled_code_and_ast(func_addr)
            code_lines = self._parse_function_code(code)
            layout = self._get_stack_layout(func_addr)
            params = self._extract_function_params(code_lines)
            self._params_cache[func_addr] = params
            vulnerabilities = self._detect_vulnerabilities_in_code(
                func_name, code_lines, ast=ast, layout=layout, func_addr=func_addr)
            metrics = self._get_function_metrics(func_addr)
            complexity = metrics.get('cc', len(code_lines) if code_lines else 0)
            basic_blocks = metrics.get('nbbs', 0)
            calls = [l for l in code_lines if re.search(r'\b(call|jmp)\b', l, re.IGNORECASE)]
            imports = [l for l in code_lines if 'import' in l.lower() or 'lib' in l.lower()]
            return FunctionAnalysis(
                name=func_name, address=func_addr,
                size=func_info.get('size', metrics.get('size', 0)),
                complexity=complexity, vulnerabilities=vulnerabilities,
                code_lines=code_lines, imports=imports, exports=[],
                basic_blocks=basic_blocks, calls=calls,
                decompiler_used=decompiler_used, params=params,
            )
        except Exception as e:
            logger.error(f"Error analyzing {func_info.get('name', '?')}: {e}")
            return FunctionAnalysis(
                name=func_info.get('name', 'unknown'),
                address=func_info.get('addr', '0x0'),
                size=0, complexity=0, vulnerabilities=[], code_lines=[],
                imports=[], exports=[], basic_blocks=0, calls=[],
                decompiler_used="error",
            )
    def _analyze_managed_function(self, func_info) -> FunctionAnalysis:
        func_name = func_info.get('name', 'unknown')
        func_addr = str(func_info.get('addr') or 'unknown')
        code_lines = list(func_info.get('code_lines') or [])
        instructions = func_info.get('cil_instructions') or []
        branches = sum(
            1 for insn in instructions
            if insn.get('mnemonic', '').startswith(
                ('br', 'beq', 'bge', 'bgt', 'ble', 'blt', 'bne', 'switch', 'leave'))
        )
        vulnerabilities = self._detect_vulnerabilities_in_code(
            func_name, code_lines, layout={}, func_addr=func_addr) if code_lines else []
        self._params_cache[func_addr] = []
        analysis_error = func_info.get('parse_error')
        if func_info.get('instruction_truncated'):
            truncation_note = "CIL instruction output truncated at safety limit"
            analysis_error = (
                f"{analysis_error}; {truncation_note}"
                if analysis_error else truncation_note
            )
        if not func_info.get('has_body'):
            decompiler_used = 'metadata-only'
        elif analysis_error:
            decompiler_used = 'dncil-partial'
        else:
            decompiler_used = 'dncil'
        return FunctionAnalysis(
            name=func_name,
            address=func_addr,
            size=func_info.get('size', 0) or 0,
            complexity=branches + 1 if instructions else 0,
            vulnerabilities=vulnerabilities,
            code_lines=code_lines,
            imports=list(func_info.get('external_calls') or []),
            exports=[],
            basic_blocks=branches + 1 if instructions else 0,
            calls=list(func_info.get('calls') or []),
            decompiler_used=decompiler_used,
            reachable=True,
            params=[],
            managed=True,
            managed_rva=func_info.get('managed_rva'),
            metadata_token=func_info.get('metadata_token'),
            is_entrypoint=bool(func_info.get('entrypoint')),
            analysis_error=analysis_error,
        )
    def _propagate_taint_interprocedural(
            self,
            analyzed_functions: List[FunctionAnalysis],
            max_depth: int = 3) -> Dict:
        """Propagate taint forward: caller → callee params, up to max_depth hops.
        Starts from each function that has taint sources (from _taint_map).
        For each call site, if a tainted arg flows into a callee param, the
        callee's param becomes the tainted variable at the next level. BFS
        continues from there, tracking the full chain and decaying confidence.
        Returns:
          {callee_name: {pos: {
              from, arg, line, param,
              level: int,       # 1, 2, or 3
              decay: float,     # 0.85 / 0.75 / 0.65
              chain: List[str], # ['A(L5) -> B.p1', 'B(L12) -> C.p2']
          }}}
        """
        DECAY = {1: 0.85, 2: 0.75, 3: 0.65}
        # Fast lookup: full name + short name
        by_name: Dict[str, FunctionAnalysis] = {}
        for fn in analyzed_functions:
            by_name[fn.name] = fn
            short = fn.name.split('.')[-1]
            if short not in by_name:
                by_name[short] = fn
        inter: Dict[str, Dict[int, Dict]] = {}
        frontier: deque = deque()
        # Seed: each function that has its own tainted vars
        for fn in analyzed_functions:
            info = self._taint_map.get(fn.address, {})
            tainted = info.get('tainted_vars', set())
            if tainted:
                frontier.append((fn, tainted, 0, []))
        visited_best: Dict[Tuple[str, int], int] = {}
        while frontier:
            caller, tainted_vars, level, chain = frontier.popleft()
            if level >= max_depth:
                continue
            for i, line in enumerate(caller.code_lines):
                for cname, args in self._extract_calls_from_line(line):
                    callee = by_name.get(cname)
                    if not callee:
                        callee = by_name.get(cname.split('.')[-1])
                    if not callee or callee.address == caller.address:
                        continue
                    if not callee.params:
                        continue
                    for pos, arg in enumerate(args):
                        if pos >= len(callee.params):
                            continue
                        if not self._is_tainted_expression(arg, tainted_vars):
                            continue
                        new_level = level + 1
                        if new_level > max_depth:
                            continue
                        key = (callee.name, pos)
                        prev = visited_best.get(key)
                        if prev is not None and prev <= new_level:
                            continue
                        visited_best[key] = new_level
                        decay = DECAY.get(new_level, 0.65)
                        step = (
                            f"{caller.name}(L{i+1}) -> "
                            f"{callee.name}.{callee.params[pos]}"
                        )
                        new_chain = chain + [step]
                        inter.setdefault(callee.name, {})[pos] = {
                            'from': caller.name,
                            'arg': arg,
                            'line': i + 1,
                            'param': callee.params[pos],
                            'level': new_level,
                            'decay': decay,
                            'chain': new_chain,
                        }
                        frontier.append((
                            callee,
                            {callee.params[pos]},
                            new_level,
                            new_chain,
                        ))
        return inter
    def _rescore_with_context(self, analyzed_functions, inter_taint):
        for fa in analyzed_functions:
            fa_addr_norm = self._normalize_addr(fa.address)
            if fa_addr_norm:
                fa.reachable = fa_addr_norm in self._reachable
            else:
                fa.reachable = True
            for v in fa.vulnerabilities:
                if not fa.reachable:
                    v.confidence = round(max(0.05, v.confidence - 0.2), 2)
                    v.severity = round(max(0.0, v.severity - 2.0), 1)
                    v.context_notes.append("function not reachable from entry points")
            if fa.name in inter_taint:
                for pos, info in inter_taint[fa.name].items():
                    param = info['param']
                    level = info.get('level', 1)
                    decay = info.get('decay', 0.85)
                    chain = info.get('chain') or []
                    for v in fa.vulnerabilities:
                        if param and re.search(r'\b' + re.escape(param) + r'\b', v.line_content):
                            if not v.taint_flow:
                                chain_str = " -> ".join(chain)
                                v.taint_flow = (
                                    f"[interproc L{level}] {chain_str} "
                                    f"-> {v.function_name} uses '{param}'"
                                )
                                boost = round(decay * 0.15, 3)
                                v.confidence = round(min(1.0, v.confidence + boost), 2)
                                sev_boost = round(decay * 1.0, 2)
                                v.severity = round(min(10.0, v.severity + sev_boost), 1)
                                v.context_notes.append(
                                    f"interprocedural taint L{level}: "
                                    f"param '{param}' from '{info['from']}' "
                                    f"(chain length {len(chain)})"
                                )
            for v in fa.vulnerabilities:
                if v.confidence < 0.6 and v.severity < 5.0:
                    continue
                m = re.search(r'\b([A-Za-z_]\w*)\s*\(', v.line_content)
                if not m:
                    continue
                sink_name = m.group(1)
                if sink_name.lower() not in [k.lower() for k in SINK_SEMANTICS]:
                    continue
                n_dec, dec_names = self._cross_decompiler_agreement(fa.address, sink_name)
                if n_dec >= 2:
                    v.context_notes.append(
                        f"cross-decompiler: '{sink_name}' seen in {', '.join(dec_names)}"
                    )
                elif n_dec == 1:
                    v.confidence = round(max(0.05, v.confidence - 0.1), 2)
                    v.severity = round(max(0.0, v.severity - 0.5), 1)
                    v.context_notes.append(
                        f"cross-decompiler: '{sink_name}' seen only in {dec_names[0]}"
                    )
                else:
                    v.context_notes.append(
                        f"cross-decompiler: '{sink_name}' not confirmed in other decompilers"
                    )
        return True

