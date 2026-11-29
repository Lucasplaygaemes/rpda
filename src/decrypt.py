"""Recuperação automática de strings cifradas (XOR + emulação ESIL)."""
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
class DecryptMixin:
    def _decrypt_arg_registers(self):
        """First two integer-argument registers for the binary's ABI.
        Previously hard-coded to SysV rdi/rsi, wrong for Windows x64
        (rcx/rdx), ARM and 32-bit x86 (best effort: eax/edx)."""
        cached = getattr(self, '_arg_regs', None)
        if cached:
            return cached
        regs = ('rdi', 'rsi')
        try:
            info = json.loads(self._execute_radare2_command('iIj') or '{}')
            arch = str(info.get('arch') or '').lower()
            bits = int(info.get('bits') or 0)
            os_name = str(info.get('os') or '').lower()
            fmt = str(info.get('bintype') or info.get('class') or '').lower()
            if arch == 'x86' and bits == 64:
                win = 'windows' in os_name or 'pe' in fmt
                regs = ('rcx', 'rdx') if win else ('rdi', 'rsi')
            elif arch == 'x86':
                regs = ('eax', 'edx')
            elif arch == 'arm' and bits == 64:
                regs = ('x0', 'x1')
            elif arch == 'arm':
                regs = ('r0', 'r1')
        except Exception:
            pass
        self._arg_regs = regs
        return regs
    def _detect_xor_decryptors(self, analyzed_functions: Optional[List] = None) -> List[Dict]:
        """Find functions whose body contains a XOR-with-constant loop.
        If `analyzed_functions` is provided, reuses the already-decompiled
        code (no extra decompilation pass). Otherwise, falls back to the
        old behavior (fetch + decompile), which is slow.
        """
        candidates: List[Dict] = []
        if analyzed_functions is not None:
            sources = []
            for fa in analyzed_functions:
                if not fa.code_lines:
                    continue
                if fa.decompiler_used in ('n/a', 'error', 'none'):
                    continue
                sources.append((fa.name, fa.address, '\n'.join(fa.code_lines)))
        else:
            sources = []
            try:
                functions = self._get_functions()
            except Exception:
                return candidates
            for func in functions[:self.max_functions]:
                name = func.get('name', '')
                addr = self._normalize_addr(func.get('addr'))
                if not addr or name.startswith(('sym.imp.', 'imp.', 'reloc.')):
                    continue
                code, _ = self._get_decompiled_code(addr)
                if not code or len(code) < 50:
                    continue
                sources.append((name, addr, code))
        for name, addr, code in sources:
            if not code or len(code) < 50:
                continue
            if not re.search(r'\b(for|while)\s*\(', code):
                continue
            xor_matches = re.findall(r'(?:\^=|[\^])\s*(0x[0-9a-fA-F]+|\b\d+\b)', code)
            if not xor_matches:
                continue
            keys: Set[int] = set()
            for m in xor_matches:
                try:
                    key = int(m, 0) if m.lower().startswith('0x') else int(m)
                    if 1 <= key <= 255:
                        keys.add(key)
                except ValueError:
                    pass
            if len(keys) == 1:
                candidates.append({
                    'func_name': name,
                    'addr': addr,
                    'key': next(iter(keys)),
                    'method': 'xor_single_byte',
                })
        return candidates
    def _raw_blob_candidates(self, known, max_blobs: int = 200) -> List[Dict]:
        """izzj only lists strings r2 already recognized, so truly encrypted
        blobs never appear there. Split .data/.rdata on NULs and keep chunks
        that are not already known."""
        out: List[Dict] = []
        seen = {s.get('vaddr') for s in known if isinstance(s, dict)}
        try:
            secs = json.loads(self._execute_radare2_command('iSj') or '[]')
        except Exception:
            return out
        for sec in secs if isinstance(secs, list) else []:
            name = str(sec.get('name', '')).lower()
            if not any(k in name for k in ('data', 'rdata', 'rodata')):
                continue
            vaddr, size = sec.get('vaddr'), sec.get('vsize') or sec.get('size')
            if not isinstance(vaddr, int) or not isinstance(size, int) or size <= 0:
                continue
            blob = self._read_bytes_at(vaddr, min(size, 4 * 1024 * 1024)) or b''
            pos = 0
            for chunk in blob.split(b'\x00'):
                start = pos
                pos += len(chunk) + 1
                if not (8 <= len(chunk) <= 200) or (vaddr + start) in seen:
                    continue
                printable = sum(1 for b in chunk if 32 <= b < 127)
                if printable / len(chunk) > 0.7:
                    continue
                out.append({'string': chunk.decode('latin-1'),
                            'vaddr': vaddr + start, 'length': len(chunk)})
                if len(out) >= max_blobs:
                    return out
        return out
    def _find_encrypted_string_candidates(
            self, min_entropy: float = 4.0, min_len: int = 8,
            max_len: int = 200) -> List[Dict]:
        """Return strings that look encrypted (high entropy, low printable ratio)."""
        candidates = []
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            return candidates
        if not isinstance(strings, list):
            return candidates
        strings = list(strings) + self._raw_blob_candidates(strings)
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            vaddr = s.get('vaddr')
            length = s.get('length') or s.get('size') or len(text)
            try:
                length = int(length)
            except (TypeError, ValueError):
                length = len(text)
            if length < min_len or length > max_len:
                continue
            if not text:
                continue
            printable = sum(1 for c in text if 32 <= ord(c) < 127)
            ratio = printable / len(text)
            if ratio > 0.7:
                continue
            data = self._read_bytes_at(vaddr, length) if isinstance(vaddr, int) else b''
            if not data:
                data = text.encode('utf-8', errors='ignore')
            if not data or len(data) < min_len:
                continue
            ent = self._compute_entropy(data)
            if ent < min_entropy or ent > 7.5:
                continue
            candidates.append({
                'addr': hex(vaddr) if isinstance(vaddr, int) else str(vaddr or '?'),
                'vaddr': vaddr,
                'length': len(data),
                'entropy': round(ent, 2),
                'data': data,
            })
        return candidates
    @staticmethod
    def _looks_like_plaintext(text: str) -> bool:
        if not text or len(text) < 4:
            return False
        printable = sum(1 for c in text if 32 <= ord(c) < 127)
        if printable / len(text) < 0.85:
            return False
        # Reject trivial repetition (e.g. "AAAA", "0000")
        if len(set(text)) <= 2 and len(text) > 4:
            return False
        # Reject pure numeric (likely an integer, not a string)
        if text.isdigit():
            return False
        # Must have some alphanumeric content
        alnum = sum(1 for c in text if c.isalnum())
        if alnum / len(text) < 0.30:
            return False
        # Must have at least 2 alphabetic chars (filters pure-symbol noise)
        alpha = sum(1 for c in text if c.isalpha())
        if alpha < 2:
            return False
        return True
    def _try_xor_decrypt(self, encrypted_data: bytes, key: int) -> Optional[str]:
        decrypted = bytes(b ^ key for b in encrypted_data)
        try:
            text = decrypted.decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            # Try splitting on NUL (common terminator)
            text = decrypted.split(b'\x00', 1)[0].decode('utf-8', errors='ignore')
        text = text.rstrip('\x00').strip()
        if self._looks_like_plaintext(text):
            return text
        return None
    def _auto_decrypt_strings(self, analyzed_functions=None,
                              max_results: int = 20) -> List[DecryptedString]:
        results: List[DecryptedString] = []
        seen_addrs: Set[Any] = set()
        decryptors = self._detect_xor_decryptors(analyzed_functions)
        encrypted = self._find_encrypted_string_candidates()
        if not decryptors or not encrypted:
            return results
        logger.info(
            f"[decrypt] {len(decryptors)} decryptor(s), "
            f"{len(encrypted)} encrypted string candidate(s)")
        # 1) Direct XOR decryption
        for dec in decryptors:
            key = dec['key']
            for enc in encrypted:
                if enc['vaddr'] in seen_addrs:
                    continue
                plaintext = self._try_xor_decrypt(enc['data'], key)
                if plaintext:
                    seen_addrs.add(enc['vaddr'])
                    results.append(DecryptedString(
                        encrypted_addr=enc['addr'],
                        encrypted_hex=enc['data'][:32].hex(),
                        decrypted=plaintext[:300],
                        method=dec['method'],
                        decrypt_function=f"{dec['func_name']} @ {dec['addr']}",
                        confidence=0.75,
                    ))
                    if len(results) >= max_results:
                        break
            if len(results) >= max_results:
                break
        # 2) ESIL emulation on top decryptors
        arg0, arg1 = self._decrypt_arg_registers()
        if len(results) < max_results:
            for dec in decryptors[:3]:
                for enc in encrypted[:5]:
                    if enc['vaddr'] in seen_addrs:
                        continue
                    emu = self._emulate_function(
                        dec['addr'],
                        register_setup={
                            arg0: enc['addr'],
                            arg1: hex(enc['length']),
                        },
                        memory_setup={enc['addr']: enc['data']},
                        max_steps=500,
                        dump_at=arg0,
                        dump_size=max(enc['length'], 64) + 32,
                    )
                    if not emu.get('success') or not emu.get('memory_dump'):
                        continue
                    try:
                        raw_bytes = bytes.fromhex(emu['memory_dump'])
                    except ValueError:
                        continue
                    text = raw_bytes.split(b'\x00', 1)[0].decode(
                        'utf-8', errors='ignore').strip()
                    if self._looks_like_plaintext(text):
                        seen_addrs.add(enc['vaddr'])
                        results.append(DecryptedString(
                            encrypted_addr=enc['addr'],
                            encrypted_hex=enc['data'][:32].hex(),
                            decrypted=text[:300],
                            method='esil_emulation',
                            decrypt_function=f"{dec['func_name']} @ {dec['addr']}",
                            confidence=0.65,
                        ))
                        if len(results) >= max_results:
                            break
                if len(results) >= max_results:
                    break
        logger.info(f"[decrypt] recovered {len(results)} plaintext string(s)")
        return results
