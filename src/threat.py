"""Threat classification: packing, crypto, IOCs, shellcode, persistence, injection."""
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
class ThreatMixin:
    def _validate_shellcode_context(self, addr: int, pattern_hex: str,
                                     ctx_len: int = 32) -> bool:
        validator = SHELLCODE_CONTEXT_VALIDATORS.get(pattern_hex.lower())
        if not validator:
            return True
        try:
            data = self._read_bytes_at(addr, ctx_len + 16)
        except Exception:
            return False
        if not data:
            return False
        pattern_len = len(pattern_hex) // 2
        after = data[pattern_len:]
        if validator == 'getpc':
            if not after:
                return False
            b0 = after[0]
            if 0x58 <= b0 <= 0x5f:
                return True
            if b0 == 0x83 and len(after) >= 3 and after[1] == 0xc4:
                return True
            if b0 == 0x81 and len(after) >= 6 and after[1] == 0xc4:
                return True
            return False
        if validator == 'syscall':
            try:
                ent = self._compute_entropy(data)
            except Exception:
                return False
            return ent >= 5.5
        return True
    def _scan_shellcode(self) -> List[Dict]:
        is_dotnet = getattr(self, 'profile', {}).get('language') == 'dotnet'
        is_installer = (
            (getattr(self, 'profile', {}).get('framework') 
             in INSTALLER_FRAMEWORKS)
        )
        findings: List[Dict] = []
        seen_addrs: Set[int] = set()
        # NSIS/Inno stubs contain call $+5, syscall, fnstenv in their
        # decompressor — those are not shellcode.
        if is_installer:
            return findings
        for hexpat, desc in SHELLCODE_BYTE_PATTERNS:
            if is_dotnet and hexpat.lower() in DOTNET_NOISE_PATTERNS:
                continue
            addrs = self._search_hex_pattern(hexpat, max_hits=5)
            for addr in addrs:
                if addr in seen_addrs:
                    continue
                sec = self._get_section_for_addr(addr)
                if not sec or not sec['exec']:
                    continue
                if not self._validate_shellcode_context(addr, hexpat):
                    continue
                seen_addrs.add(addr)
                sample = self._read_bytes_at(addr, 64)
                entropy = round(self._compute_entropy(sample), 2) if sample else 0.0
                conf = 'high' if sec['write'] else 'medium'
                findings.append({
                    'pattern': desc,
                    'addr': hex(addr),
                    'hex': hexpat,
                    'entropy': entropy,
                    'section': sec['name'],
                    'section_perm': sec['perm'],
                    'confidence': conf,
                    'mitre': 'T1027',
                })
        for sec in self._get_sections():
            if not isinstance(sec, dict):
                continue
            perm = (sec.get('perm', '') or '').lower()
            if 'w' in perm and 'x' in perm:
                vaddr = sec.get('vaddr', 0)
                vsize = sec.get('vsize', 0) or sec.get('size', 0)
                if not (isinstance(vaddr, int) and isinstance(vsize, int) and vsize > 64):
                    continue
                sample = self._sample_section_bytes(vaddr, vsize)
                ent = round(self._compute_entropy(sample), 2) if sample else 0.0
                if ent > 6.5:
                    findings.append({
                        'pattern': f"RWX section with high entropy ({ent})",
                        'addr': hex(vaddr),
                        'section': sec.get('name', '?'),
                        'section_perm': perm,
                        'entropy': ent,
                        'confidence': 'high',
                        'mitre': 'T1055',
                    })
        return findings
    def _detect_packing(self) -> Dict:
        result = {
            'is_packed': False,
            'packer_name': None,
            'sections': [],
            'entrypoint_anomaly': False,
        }
        sections = self._get_sections()
        if not sections:
            return result
        packer_sigs = {
            'upx':        r'(?i)^UPX',
            'themida':    r'(?i)(themida|winlice)',
            'vmprotect':  r'(?i)(\.vmp[0-9]?|vmp_)',
            'aspack':     r'(?i)(aspack|\.adata)',
            'mpress':     r'(?i)\.MPRESS',
            'enigma':     r'(?i)\.enigma',
            'obsidium':   r'(?i)\.obsidium',
            'mew':        r'(?i)\.mew',
            'petite':     r'(?i)petite',
        }
        ep = self._get_entrypoint()
        for sec in sections:
            if not isinstance(sec, dict):
                continue
            name = sec.get('name', '') or ''
            vaddr = sec.get('vaddr', 0)
            vsize = sec.get('vsize', 0) or sec.get('size', 0)
            psize = sec.get('size', vsize)
            for packer, sig in packer_sigs.items():
                if re.search(sig, name):
                    result['is_packed'] = True
                    result['packer_name'] = packer
                    break
            ent = None
            if psize and psize > 256:
                data = self._sample_section_bytes(vaddr, psize)
                if data:
                    ent = round(self._compute_entropy(data), 2)
            perm = sec.get('perm', '')
            is_wx = isinstance(perm, str) and ('w' in perm.lower() and 'x' in perm.lower())
            if is_wx:
                result['is_packed'] = True
                if not result['packer_name']:
                    result['packer_name'] = 'unknown (W+X section)'
            if ent is not None and ent > 7.2 and name.lower() not in (
                    '.rodata', '.rdata', '.data', '.rsrc', '.reloc', '.bss',
                    '.pdata', '.tls'):
                result['is_packed'] = True
                if not result['packer_name']:
                    result['packer_name'] = 'unknown (high-entropy section)'
            result['sections'].append({
                'name': name,
                'vaddr': hex(vaddr) if isinstance(vaddr, int) else str(vaddr),
                'size': psize,
                'entropy': ent,
                'wx': is_wx,
            })
            if ep is not None and isinstance(vaddr, int) and vaddr <= ep < vaddr + (vsize or psize or 0):
                if ent is not None and ent > 7.2 and 'text' not in name.lower():
                    result['entrypoint_anomaly'] = True
        return result
    def _detect_crypto_constants(self) -> List[Dict]:
        found: List[Dict] = []
        seen = set()
        # Só padrões longos de tabelas (ver constants.CRYPTO_HEX_PATTERNS):
        # constantes de 4 bytes casavam por acaso em binários grandes.
        for label, hexpat in CRYPTO_HEX_PATTERNS:
            addrs = self._search_hex_pattern(hexpat, max_hits=1)
            if not addrs:
                continue
            algo = label.split()[0]
            if algo in seen:
                continue
            seen.add(algo)
            found.append({
                'algo': label,
                'addr': hex(addrs[0]),
                'pattern': hexpat,
            })
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            strings = []
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            for algo, needle in CRYPTO_STRING_PATTERNS:
                if needle in text and algo not in seen:
                    seen.add(algo)
                    vaddr = s.get('vaddr')
                    found.append({
                        'algo': algo,
                        'addr': hex(vaddr) if isinstance(vaddr, int) else str(vaddr or '?'),
                        'pattern': needle[:30],
                    })
        return found
    @staticmethod
    def _is_plausible_ip(ip: str) -> bool:
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        if any(len(part) > 1 and part.startswith('0') for part in parts):
            return False
        try:
            octets = [int(p) for p in parts]
        except ValueError:
            return False
        if octets[1] == 0 and octets[2] == 0 and octets[3] == 0:
            return False
        if octets[0] == 0:
            return False
        if octets[0] == 10:
            return False
        if octets[0] == 127:
            return False
        if octets[0] == 172 and 16 <= octets[1] <= 31:
            return False
        if octets[0] == 192 and octets[1] == 168:
            return False
        if octets[0] == 169 and octets[1] == 254:
            return False
        if octets[0] >= 224:
            return False
        if all(o == 0 for o in octets):
            return False
        if all(o == 255 for o in octets):
            return False
        # mascaras / broadcast (255.255.255.0, 5.255.255.255) nao sao enderecos de C2
        if octets.count(255) >= 2 or octets[3] == 255:
            return False
        # a.b.c.0 = endereco de rede / numero de versao (6.8.1.0), nao um host
        if octets[3] == 0:
            return False
        return True
    @staticmethod
    def _ip_is_version_context(full_text: str, match_start: int, match_end: int) -> bool:
        lo = max(0, match_start - 20)
        prefix = full_text[lo:match_start].lower()
        if 'version=' in prefix or 'culture=' in prefix or 'publickeytoken=' in prefix:
            return True
        suffix = full_text[match_end:match_end + 3]
        if suffix.startswith(', ') or suffix.startswith(','):
            return True
        return False
    @staticmethod
    def _is_plausible_domain(domain: str) -> bool:
        base = domain.split('.')[0]
        if len(base) < 3:
            return False
        domain_lower = domain.lower()
        tld = domain_lower.rsplit('.', 1)[-1]
        # arena.cc, strutil.h, ... são nomes de arquivos-fonte, não domínios
        if tld in SOURCE_FILE_TLDS:
            return False
        # namespaces/recursos .NET parecem dominios: system.io, costura.ru, microsoft.win32...
        if base.lower() in ('system', 'microsoft', 'costura', 'newtonsoft', 'fody', 'mono', 'windows') \
                and domain_lower.count('.') <= 2:
            return False
        # Nomes com '_' ou só um rótulo curto raramente são domínios reais
        if '_' in domain_lower:
            return False
        if (domain_lower in SIGNATURE_DOMAIN_WHITELIST
                or any(domain_lower.endswith('.' + trusted)
                       for trusted in SIGNATURE_DOMAIN_WHITELIST)):
            return False
        return True
    @staticmethod
    def _clean_url(url: str) -> str:
        """Remove lixo colado ao fim (bytes DER/ASN.1 apos o NUL: 'p7c0#', 'repository0')."""
        u = url.strip().rstrip('#?&;,.:)')
        u = re.sub(r'(\.(?:crt|cer|pem|sig|p7[bcsm]|crl|der))\d?$', r'\1', u, flags=re.IGNORECASE)
        return u
    @staticmethod
    def _is_ca_host(host: str) -> bool:
        host = host.lower().split(':')[0]
        return any(host == d or host.endswith('.' + d) for d in CA_INFRA_DOMAINS)
    @staticmethod
    def _is_plausible_url(url: str) -> bool:
        u = url.strip()
        hm = re.match(r'https?://([^/]+)', u, re.IGNORECASE)
        if hm and ThreatMixin._is_ca_host(hm.group(1)):
            return False
        if re.search(r'%(?:[0-9]+\$)?[sdif]', u, re.IGNORECASE):
            return False
        for pat in SIGNATURE_URL_PATTERNS:
            if re.match(pat, u, re.IGNORECASE):
                return False
        for suf in SIGNATURE_URL_SUFFIXES:
            if u.lower().endswith(suf):
                return False
        return True
    def _extract_iocs(self) -> Dict:
        iocs = {
            'ips': [], 'urls': [], 'domains': [], 'emails': [],
            'mutexes': [], 'registry_paths': [], 'file_paths': [],
            'hashes': {'md5': [], 'sha1': [], 'sha256': []},
        }
        seen = {k: set() for k in
                ('ips', 'urls', 'domains', 'emails', 'mutexes', 'registry_paths', 'file_paths',
                 'md5', 'sha1', 'sha256')}
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            strings = []
        if not isinstance(strings, list):
            return iocs
        ip_re = re.compile(
            r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
            r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
        oid_re = re.compile(r'(?<!\d)(?:\d{1,3}\.){4,}\d{1,3}(?!\d)')
        url_re = re.compile(r'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+')
        domain_re = re.compile(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
            r'(?:com|net|org|io|ru|cn|info|top|xyz|online|tech|site|club|gov|edu|mil|int|co|me|tv|tk|ml|ga|cf|gq)\b',
            re.IGNORECASE)
        email_re = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
        md5_re = re.compile(r'\b[0-9a-fA-F]{32}\b')
        sha1_re = re.compile(r'\b[0-9a-fA-F]{40}\b')
        sha256_re = re.compile(r'\b[0-9a-fA-F]{64}\b')
        mutex_re = re.compile(r'(?:Global|Local)\\[A-Za-z0-9_\-\\{}.]+')
        reg_re = re.compile(r'(?:SOFTWARE|SYSTEM|HKEY_[A-Z_]+)\\[A-Za-z0-9_\{}. \-]{4,}')
        path_re = re.compile(
            r'(?:[A-Za-z]:\\|%(?:TEMP|APPDATA|USERPROFILE|SystemRoot|ProgramData)%)'
            r'[A-Za-z0-9_\{}. \-]{4,}')
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            if len(text) < 4:
                continue
            if not self._is_plausible_string(text):
                continue
            if re.search(r'(Version=|Culture=|PublicKeyToken=|xmlns=|schema=)',
                         text, re.IGNORECASE):
                continue
            if '%' in text and len(text) < 8:
                continue
            vaddr = s.get('vaddr')
            ah = hex(vaddr) if isinstance(vaddr, int) else str(vaddr or '?')
            oid_spans = [m.span() for m in oid_re.finditer(text)]
            
            for m in url_re.finditer(text):
                u = self._clean_url(m.group(0))
                if not self._is_plausible_url(u):
                    continue
                host_match = re.search(r'https?://([^/]+)', u)
                if host_match:
                    host = host_match.group(1).lower()
                    trusted_domains = (
                        set(GENERIC_TOOL_DOMAINS)
                        | set(SIGNATURE_DOMAIN_WHITELIST)
                    )
                    if any(host == d or host.endswith('.' + d)
                           for d in trusted_domains):
                        continue
                if u not in seen['urls']:
                    seen['urls'].add(u)
                    iocs['urls'].append({'value': u, 'addr': ah})
            for m in ip_re.finditer(text):
                ip = m.group(0)
                if any(start <= m.start() and end >= m.end()
                       for start, end in oid_spans):
                    continue
                if not self._is_plausible_ip(ip):
                    continue
                if self._ip_is_version_context(text, m.start(), m.end()):
                    continue
                ctx_lo = max(0, m.start() - 40)
                ctx = text[ctx_lo:m.start()].lower()
                if any(k in ctx for k in ('version', '.dll', 'mscorlib',
                                          'system.', 'assembly')):
                    continue
                if ip not in seen['ips']:
                    seen['ips'].add(ip)
                    iocs['ips'].append({'value': ip, 'addr': ah})
            for m in domain_re.finditer(text):
                d = m.group(0).lower()
                if d.endswith('.cc') and text.strip().lower() == d:
                    continue
                if not self._is_plausible_domain(d):
                    continue
                if len(d.split('.')[0]) < 5:
                    continue
                trusted_domains = (
                    set(GENERIC_TOOL_DOMAINS)
                    | set(SIGNATURE_DOMAIN_WHITELIST)
                )
                if d in trusted_domains or any(
                        d.endswith('.' + trusted)
                        for trusted in trusted_domains):
                    continue
                ctx_lo = max(0, m.start() - 40)
                ctx = text[ctx_lo:m.start()].lower()
                if any(k in ctx for k in ('version=', 'culture=',
                                          'mscorlib', 'system.', 'assembly')):
                    continue
                if d in seen['domains']:
                    continue
                if any(d in u['value'].lower() for u in iocs['urls']):
                    continue
                seen['domains'].add(d)
                iocs['domains'].append({'value': d, 'addr': ah})
            for m in email_re.finditer(text):
                e = m.group(0)
                if e not in seen['emails']:
                    seen['emails'].add(e)
                    iocs['emails'].append({'value': e, 'addr': ah})
            for rx, key in ((md5_re, 'md5'), (sha1_re, 'sha1'), (sha256_re, 'sha256')):
                for m in rx.finditer(text):
                    h = m.group(0).lower()
                    if all(c == h[0] for c in h):
                        continue
                    if h not in seen[key]:
                        seen[key].add(h)
                        iocs['hashes'][key].append({'value': h, 'addr': ah})
            for m in mutex_re.finditer(text):
                mx = m.group(0)
                if mx not in seen['mutexes']:
                    seen['mutexes'].add(mx)
                    iocs['mutexes'].append({'value': mx, 'addr': ah})
            for m in reg_re.finditer(text):
                r = m.group(0).strip()
                if len(r) > 15 and r not in seen['registry_paths']:
                    seen['registry_paths'].add(r)
                    iocs['registry_paths'].append({'value': r, 'addr': ah})
            for m in path_re.finditer(text):
                p = m.group(0).strip()
                if len(p) > 10 and p not in seen['file_paths']:
                    seen['file_paths'].add(p)
                    iocs['file_paths'].append({'value': p, 'addr': ah})
        for k in ('ips', 'urls', 'domains', 'emails', 'mutexes', 'registry_paths', 'file_paths'):
            if len(iocs[k]) > 50:
                iocs[k] = iocs[k][:50]
        for k in ('md5', 'sha1', 'sha256'):
            if len(iocs['hashes'][k]) > 20:
                iocs['hashes'][k] = iocs['hashes'][k][:20]
        return iocs
    def _pe_security_dir(self) -> Tuple[int, int]:
        """(offset, size) do diretorio de seguranca (Authenticode) do PE, ou (0, 0)."""
        try:
            with open(self.binary_path, 'rb') as f:
                dos = f.read(64)
                if dos[:2] != b'MZ':
                    return 0, 0
                pe = int.from_bytes(dos[60:64], 'little')
                f.seek(pe)
                if f.read(4) != b'PE\0\0':
                    return 0, 0
                f.seek(pe + 24)
                magic = int.from_bytes(f.read(2), 'little')
                dd = pe + 24 + (112 if magic == 0x20b else 96)
                f.seek(dd + 4 * 8)
                off = int.from_bytes(f.read(4), 'little')
                size = int.from_bytes(f.read(4), 'little')
                return off, size
        except Exception:
            return 0, 0
    def _detect_overlay(self) -> Tuple[int, str]:
        try:
            sections = self._get_sections()
            if not sections:
                return 0, 'none'
            try:
                file_size = os.path.getsize(self.binary_path)
            except Exception:
                file_size = 0
            if file_size <= 0:
                return 0, 'none'
            last_end = 0
            for sec in sections:
                if not isinstance(sec, dict):
                    continue
                paddr = sec.get('paddr', 0)
                size = sec.get('size', 0) or 0
                if isinstance(paddr, str):
                    try:
                        paddr = int(paddr, 16)
                    except Exception:
                        continue
                if isinstance(size, str):
                    try:
                        size = int(size, 16)
                    except Exception:
                        continue
                last_end = max(last_end, int(paddr) + int(size))
            overlay = file_size - last_end
            if overlay <= 64:
                return 0, 'none'
            sig_off, sig_size = self._pe_security_dir()
            signed = bool(sig_size and sig_off >= last_end and sig_off + sig_size >= file_size - 8)
            self._overlay_info = {'total': overlay, 'signature_bytes': sig_size if signed else 0}
            data_end = sig_off if signed else file_size
            data_len = data_end - last_end
            if signed and data_len <= 64:
                return overlay, 'authenticode'
            try:
                with open(self.binary_path, 'rb') as f:
                    f.seek(last_end)
                    body = f.read(min(max(data_len, 0), 4 << 20))
            except Exception:
                body = b''
            head = body[:512]
            # AutoIt compilado: script anexado ao PE (marcador GUID / AU3!EAxx)
            if (bytes.fromhex('a3484bbe986c4aa9994c530a86d6487d') in body
                    or b'AU3!EA0' in body):
                self._overlay_info['content'] = 'AutoIt compiled script'
                return data_len, 'autoit'
            if head:
                if (len(head) >= 8
                        and head[4:6] == b'\x00\x02'
                        and head[6:8] == b'\x02\x00'):
                    return overlay, 'authenticode'
                if head[:2] == b'MZ' or head[:4] == b'\x7fELF':
                    return overlay, 'executable'
                if b'\xef\xbe\xad\xde' in head[:256]:
                    return overlay, 'nsis'
                if b'Inno Setup' in head:
                    return overlay, 'inno_setup'
                if b'Nullsoft' in head or b'NSIS' in head:
                    return overlay, 'nsis'
                if head[:2] == b'PK':
                    return overlay, 'zip'
                if b'BSJB' in head:
                    return overlay, 'manifest'
            fw = (self.profile or {}).get('framework') or ''
            if fw in INSTALLER_FRAMEWORKS:
                return overlay, fw
            return overlay, 'unknown'
        except Exception:
            return 0, 'none'
    def _detect_anomalous_sections(self) -> List[Dict]:
        anomalies = []
        for sec in self._get_sections():
            if not isinstance(sec, dict):
                continue
            name = (sec.get('name', '') or '').strip()
            if not name:
                continue
            lname = name.lower()
            if any(kw in lname for kw in ('code', 'exec', 'inv', 'mal', 'hack',
                                          'shell', 'payload', 'stub')):
                anomalies.append({'type': 'suspicious_name', 'section': name})
            perm = sec.get('perm', '')
            if isinstance(perm, str) and 'w' in perm.lower() and 'x' in perm.lower():
                anomalies.append({'type': 'writable_executable',
                                  'section': name, 'perm': perm})
        return anomalies
    def _check_api_referenced_by(self, api_name: str) -> Dict:
        if api_name in getattr(self, '_api_ref_cache', {}):
            return self._api_ref_cache[api_name]
        result = {'imported': False, 'called_in': [], 'reachable_calls': []}
        try:
            full = self._execute_radare2_command('is') or ''
            raw = '\n'.join(
                ln for ln in full.split('\n') if api_name in ln)
            if not raw:
                if not hasattr(self, '_api_ref_cache'):
                    self._api_ref_cache = {}
                self._api_ref_cache[api_name] = result
                return result
            result['imported'] = True
            api_addrs: List[str] = []
            seen: Set[str] = set()
            for line in raw.split('\n'):
                if not line.strip():
                    continue
                m = re.search(r'0x[0-9a-fA-F]+', line)
                if not m:
                    continue
                addr = m.group(0)
                if addr in seen:
                    continue
                seen.add(addr)
                api_addrs.append(addr)
            api_addrs = api_addrs[:20]
            seen_fcns: Set[str] = set()
            for api_addr in api_addrs:
                raw2 = self._execute_radare2_command(f'axtj @ {api_addr}')
                if not raw2:
                    continue
                try:
                    xrefs = json.loads(raw2)
                except json.JSONDecodeError:
                    continue
                if not isinstance(xrefs, list):
                    continue
                for r in xrefs:
                    if not isinstance(r, dict):
                        continue
                    fcn = r.get('fcn_addr')
                    fcn_name = r.get('fcn_name', '')
                    if not fcn:
                        continue
                    fcn_hex = self._normalize_addr(fcn)
                    if not fcn_hex or fcn_hex in seen_fcns:
                        continue
                    seen_fcns.add(fcn_hex)
                    info = {'addr': fcn_hex, 'name': fcn_name}
                    result['called_in'].append(info)
                    if fcn_hex in self._reachable:
                        result['reachable_calls'].append(info)
        except Exception:
            pass
        if not hasattr(self, '_api_ref_cache'):
            self._api_ref_cache = {}
        self._api_ref_cache[api_name] = result
        return result
    def _find_string_matches(self, strings_data: List[Dict],
                             pattern: str) -> List[Dict]:
        matches = []
        for s in strings_data:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            if len(text) < 4:
                continue
            if not self._is_plausible_string(text):
                continue
            if re.search(pattern, text):
                matches.append({
                    'string': text[:200],
                    'vaddr': s.get('vaddr'),
                })
                if len(matches) >= 5:
                    break
        return matches
    def _check_refs_to_addr(self, vaddr) -> Tuple[List[Dict], List[Dict]]:
        refs, reachable = [], []
        try:
            vaddr_hex = hex(vaddr) if isinstance(vaddr, int) else str(vaddr)
            raw = self._execute_radare2_command(f'axtj @ {vaddr_hex}')
            if not raw:
                return refs, reachable
            xrefs = json.loads(raw)
            if not isinstance(xrefs, list):
                return refs, reachable
            for r in xrefs:
                if isinstance(r, dict):
                    fcn = r.get('fcn_addr')
                    fcn_name = r.get('fcn_name', '')
                    if fcn:
                        fcn_hex = self._normalize_addr(fcn)
                        if not fcn_hex:
                            continue
                        info = {'addr': fcn_hex, 'name': fcn_name}
                        refs.append(info)
                        if fcn_hex in self._reachable:
                            reachable.append(info)
        except Exception:
            pass
        return refs, reachable
    @staticmethod
    def _confidence_from_refs(refs: List[Dict],
                              reachable: List[Dict]) -> str:
        if reachable:
            return 'high'
        if refs:
            return 'medium'
        return 'low'
    def _classify_threat(self, analysis_results: Dict) -> ThreatReport:
        packing = self._detect_packing()
        crypto = self._detect_crypto_constants()
        iocs = self._extract_iocs()
        shellcode = self._scan_shellcode()
        imports_raw = analysis_results.get('import_export', {}).get('imports', [])
        import_symbols: Set[str] = set()
        for line in imports_raw:
            if not isinstance(line, str) or not line.strip():
                continue
            token = line.split()[-1]
            sym = self._normalize_import_symbol(token)
            if sym:
                import_symbols.add(sym)
                # ANSI/wide variants: CreateFileA/CreateFileW -> createfile
                if len(sym) > 3 and sym[-1] in 'aw' and sym[-2].islower():
                    import_symbols.add(sym[:-1])
        def has_import(*names: str) -> bool:
            lowered = {self._normalize_import_symbol(n) for n in names}
            return bool(lowered & import_symbols)
        try:
            raw = self._execute_radare2_command('izzj')
            strings_data = json.loads(raw) if raw else []
        except Exception:
            strings_data = []
        persistence, anti_debug, injection = [], [], []
        credential_access, mining = [], []
        for pat, desc, tid in PERSISTENCE_PATTERNS:
            matches = self._find_string_matches(strings_data, pat)
            if not matches:
                continue
            best = matches[0]
            refs, reachable = self._check_refs_to_addr(best['vaddr'])
            conf = self._confidence_from_refs(refs, reachable)
            persistence.append({
                'indicator': desc,
                'mitre': tid,
                'confidence': conf,
                'string': best['string'][:80],
                'referenced_by': refs[:3],
                'reachable_refs': reachable[:3],
            })
        for pat, desc, tid in ANTI_DEBUG_PATTERNS:
            api_match = re.match(r'\(\?i\)\\b(\w+)\\b', pat)
            if api_match:
                api_name = api_match.group(1)
                usage = self._check_api_referenced_by(api_name)
                if usage['imported']:
                    conf = 'high' if usage['reachable_calls'] else (
                        'medium' if usage['called_in'] else 'low')
                    anti_debug.append({
                        'indicator': f"{desc} (API)",
                        'mitre': tid,
                        'confidence': conf,
                        'called_in': usage['called_in'][:3],
                        'reachable_calls': usage['reachable_calls'][:3],
                    })
                    continue
            matches = self._find_string_matches(strings_data, pat)
            if matches:
                refs, reachable = self._check_refs_to_addr(matches[0]['vaddr'])
                conf = self._confidence_from_refs(refs, reachable)
                anti_debug.append({
                    'indicator': f"{desc} (string)",
                    'mitre': tid,
                    'confidence': conf,
                    'string': matches[0]['string'][:80],
                    'reachable_refs': reachable[:3],
                })
        for api, tid in INJECTION_APIS.items():
            usage = self._check_api_referenced_by(api)
            if not usage['imported']:
                continue
            conf = 'high' if usage['reachable_calls'] else (
                'medium' if usage['called_in'] else 'low')
            injection.append({
                'api': api,
                'mitre': tid,
                'confidence': conf,
                'called_in': usage['called_in'][:3],
                'reachable_calls': usage['reachable_calls'][:3],
            })
        # A lone WriteProcessMemory/VirtualAllocEx is common in debuggers,
        # JITs and games. Without the alloc+write+execute combination every
        # injection API is demoted to 'low' (counts little, is not hard
        # evidence on its own).
        _names = {str(i['api']).lower() for i in injection}
        _chain = ({'virtualallocex', 'writeprocessmemory'} <= _names
                  and bool(_names & {'createremotethread', 'ntcreatethreadex',
                                     'queueuserapc', 'setthreadcontext'}))
        if not _chain:
            for i in injection:
                if i['confidence'] in ('high', 'medium'):
                    i['confidence'] = 'low'
        for api in STEALER_CREDENTIAL_APIS:
            usage = self._check_api_referenced_by(api)
            if not usage['imported']:
                continue
            conf = 'high' if usage['reachable_calls'] else (
                'medium' if usage['called_in'] else 'low')
            credential_access.append({
                'api': api,
                'confidence': conf,
                'called_in': usage['called_in'][:3],
                'reachable_calls': usage['reachable_calls'][:3],
            })
        for item in strings_data:
            if not isinstance(item, dict):
                continue
            value = item.get('string') or ''
            for pattern, description in MINING_STRING_PATTERNS:
                if not re.search(pattern, value):
                    continue
                refs, reachable = self._check_refs_to_addr(item.get('vaddr'))
                mining.append({
                    'indicator': description,
                    'confidence': self._confidence_from_refs(refs, reachable),
                    'string': value[:120],
                    'referenced_by': refs[:3],
                    'reachable_refs': reachable[:3],
                })
                break
        overlay_size, overlay_kind = self._detect_overlay()
        anomalies = self._detect_anomalous_sections()
        fw = (self.profile or {}).get('framework') or ''
        is_installer = fw in INSTALLER_FRAMEWORKS
        score = 0.0
        breakdown: Dict[str, float] = defaultdict(float)
        def _pts(cat: str, value: float):
            nonlocal score
            score += value
            breakdown[cat] += value
        reasons: List[str] = []
        mitre = set()
        if packing.get('is_packed'):
            if is_installer:
                reasons.append(
                    f"packed installer stub: {packing.get('packer_name', 'unknown')} (expected)")
            else:
                _pts('packing', 30)
                reasons.append(f"packed: {packing.get('packer_name', 'unknown')}")
        if packing.get('entrypoint_anomaly') and not is_installer:
            _pts('packing', 20)
            reasons.append("entry point in anomalous section")
        crypto_pts = 0
        embedded_lib = False
        if crypto:
            # >= 3 algoritmos distintos = biblioteca de crypto/TLS linkada
            # estaticamente (OpenSSL, BoringSSL, Chromium...), nao malware.
            embedded_lib = len(crypto) >= 3
            if not (is_installer or embedded_lib):
                crypto_pts = min(10, len(crypto) * 3)
            if crypto_pts > 0:
                _pts('crypto', crypto_pts)
                reasons.append(f"crypto: {', '.join(c['algo'] for c in crypto)}")
            elif embedded_lib:
                reasons.append(
                    f"crypto: {len(crypto)} algorithms (embedded crypto "
                    f"library, 0 pts)")
        n_urls = len(iocs.get('urls', []))
        n_ips = len(iocs.get('ips', []))
        n_domains = len(iocs.get('domains', []))
        n_network = n_urls + n_ips + n_domains
        if n_network > 0:
            # Dominios sem xref valem pouco (sao strings de bibliotecas);
            # URLs e IPs literais valem mais. Teto baixo.
            ioc_pts = min(10, n_urls * 2 + n_ips * 3 + n_domains * 0.5)
            if is_installer:
                ioc_pts = min(5, ioc_pts)
            elif (self.profile or {}).get('language') == 'dotnet':
                ioc_pts = min(8, ioc_pts)
            _pts('network_iocs', ioc_pts)
            reasons.append(f"IOCs: {n_urls} URLs, {n_ips} IPs, {n_domains} domains")
        if iocs.get('mutexes'):
            _pts('mutexes', 5)
            reasons.append(f"mutexes: {len(iocs['mutexes'])}")
        suspicious_strings = analysis_results.get('interesting_strings', []) or []
        known_hits = [s for s in suspicious_strings if s.get('kind') == 'known_malware']
        if known_hits:
            families = sorted({h.get('malware_family', '?') for h in known_hits})
            strong = any(h.get('confidence', 'high') == 'high' for h in known_hits)
            _pts('known_malware', 80 if strong else 50)
            reasons.append(f"known malware artifacts: {', '.join(families)}")
            for h in known_hits:
                m = h.get('mitre', '')
                if isinstance(m, list):
                    for x in m:
                        mitre.add(x)
                elif m:
                    mitre.add(m)
        sig_db = getattr(self, 'signatures', None)
        string_kind_weights = {
            'antirecovery': (20, 'anti-recovery commands'),
            'lateral':      (15, 'lateral movement'),
            'cmdline':      (20, 'command execution'),
            'shell':        (8,  'shell execution'),
            'creds':        (5,  'credential strings'),
            'sqlish':       (3,  'SQL strings'),
        }
        string_score = 0
        string_reasons = set()
        for s in suspicious_strings:
            kind = s.get('kind', '')
            if kind in string_kind_weights:
                weight, label = string_kind_weights[kind]
                if sig_db:
                    weight = sig_db.get_weight(kind, weight)
                string_score += weight
                string_reasons.add(label)
        if string_score > 0:
            cap = 5 if is_installer else 40
            _pts('strings', min(string_score, cap))
            reasons.append(f"suspicious strings: {', '.join(sorted(string_reasons))}")
        def _weight(items):
            w = 0
            counted = 0
            for it in items:
                c = it.get('confidence', 'low')
                if c == 'low':
                    has_ref = bool(it.get('reachable_refs')
                                   or it.get('called_in')
                                   or it.get('reachable_calls'))
                    if not has_ref:
                        continue
                w += {'high': 15, 'medium': 8, 'low': 3}[c]
                counted += 1
            return w, counted
        if persistence:
            w, n = _weight(persistence)
            if n > 0:
                _pts('persistence', min(35, w))
                reasons.append(
                    f"persistence: {n} indicator(s) "
                    f"(high: {sum(1 for p in persistence if p['confidence']=='high')})")
                for p in persistence:
                    mitre.add(p['mitre'])
        if anti_debug:
            w, n = _weight(anti_debug)
            if is_installer and n <= 2:
                w, n = 0, 0
            if n > 0:
                _pts('anti_debug', min(30, w))
                reasons.append(
                    f"anti-debug/VM: {n} indicator(s) "
                    f"(high: {sum(1 for a in anti_debug if a['confidence']=='high')})")
                for a in anti_debug:
                    mitre.add(a['mitre'])
        if injection:
            w, n = _weight(injection)
            if n > 0:
                _pts('injection', min(35, w))
                reasons.append(
                    f"injection: {', '.join(i['api'] for i in injection)} "
                    f"(high: {sum(1 for i in injection if i['confidence']=='high')})")
                for i in injection:
                    mitre.add(i['mitre'])
        _inj_apis = {str(i.get('api', '')).lower() for i in injection}
        if {'virtualallocex', 'writeprocessmemory'} <= _inj_apis and (
                _inj_apis & {'createremotethread', 'ntcreatethreadex',
                             'queueuserapc', 'setthreadcontext'}):
            _pts('injection_chain', 15)
            reasons.append(
                "classic injection chain: alloc + write + remote execution")
        if shellcode:
            high_sc = sum(1 for s in shellcode if s.get('confidence') == 'high')
            med_sc = sum(1 for s in shellcode if s.get('confidence') == 'medium')
            _pts('shellcode', min(40, len(shellcode) * 8 + high_sc * 5))
            reasons.append(
                f"shellcode patterns: {len(shellcode)} "
                f"(high: {high_sc}, medium: {med_sc})")
            for s in shellcode:
                mitre.add(s.get('mitre', 'T1027'))
        file_io_present = has_import(
            'createfilea', 'createfilew', 'createfile2', 'writefile',
            'fopen', 'fwrite', 'open', 'openat', 'open64')
        net_present = has_import(
            'socket', 'connect', 'send', 'recv', 'recvfrom', 'sendto',
            'winhttpopen', 'winhttpconnect',
            'internetopen', 'internetopenurla', 'internetopenurlw',
            'wsastartup', 'getaddrinfo', 'gethostbyname', 'curl_easy_perform')
        if file_io_present:
            _pts('imports', 3)
        if net_present:
            _pts('imports', 5)
            if n_network > 0:
                _pts('imports', 5)
        if crypto_pts > 0 and (n_urls > 0 or n_ips > 0):
            _pts('crypto_network', 15)
            reasons.append("crypto + network: possible C2")
        re_ctx = analysis_results.get('re_context') or {}
        resources = re_ctx.get('resources') or []
        exec_resources = [r for r in resources
                          if r.get('magic') in ('PE_EXECUTABLE', 'ELF_EXECUTABLE')]
        if exec_resources:
            if is_installer:
                reasons.append(
                    f"embedded executable in resources ({len(exec_resources)}) — "
                    f"installer payload (benign)")
            else:
                _pts('embedded_exe', 30)
                reasons.append(
                    f"embedded executable in resources: {len(exec_resources)}")
                mitre.add('T1027')
        if overlay_size > 0 and overlay_kind == 'executable':
            _pts('overlay', 20)
            reasons.append(f"overlay: {overlay_size} bytes with embedded executable")
        elif overlay_size > 0 and overlay_kind == 'autoit':
            reasons.append(
                f"overlay: {overlay_size} bytes (AutoIt compiled script; behaviour lives in the script, "
                f"imports describe the interpreter)")
        elif overlay_size > 0 and overlay_kind == 'unknown' and not is_installer:
            _pts('overlay', 5)
            reasons.append(f"overlay: {overlay_size} bytes (unknown content)")
        if anomalies:
            if is_installer:
                reasons.append(
                    f"anomalous sections: {len(anomalies)} (installer stub, expected)")
            else:
                _pts('anomalous_sections', min(15, len(anomalies) * 5))
                reasons.append(f"anomalous sections: {len(anomalies)}")
        auth: Dict = {}
        try:
            from . import authenticode as _auth
            auth = _auth.parse(self.binary_path)
        except Exception as e:
            logger.debug(f"authenticode parse failed: {e}")
        if overlay_kind == 'authenticode' and not auth.get('present'):
            reasons.append(
                'Authenticode certificate-table marker detected; '
                'signature integrity and signer trust were not validated')
        if auth.get('present'):
            from . import authenticode as _auth
            reasons.append("Authenticode signature: " + _auth.summary_line(auth) +
                           " (signature and certificate chain NOT validated)")
        m = self.mitigations or {}
        if not m.get('pie') and not m.get('canary') and not m.get('nx'):
            _pts('mitigations', 5)
            reasons.append("no modern mitigations")
        normal_apis = {'printf', 'malloc', 'free', 'read', 'write', 'exit',
                       'strlen', 'memcpy', 'fopen', 'fwrite'}
        n_normal = len(normal_apis & import_symbols)
        has_normal_base = n_normal >= 3
        has_anomaly = (overlay_kind == 'executable'
                       or bool(anomalies)
                       or packing.get('entrypoint_anomaly', False))
        if auth.get('present'):
            _sg = auth.get('signer') or {}
            _bad = bool(
                known_hits
                or any(p.get('confidence') in ('high', 'medium') for p in persistence)
                or any(i.get('confidence') in ('high', 'medium') for i in injection)
                or any(c.get('confidence') == 'high' for c in credential_access)
                or any(x.get('confidence') == 'high' for x in shellcode))
            if (auth.get('integrity') == 'match' and _sg and not _sg.get('self_signed')
                    and auth.get('cert_valid', True) and not _bad and score > 0):
                applied = min(15.0, score)
                reasons.append(f"authenticode-signed (-{applied:.0f} from {score:.0f}): signed by "
                               f"{_sg.get('subject_cn') or _sg.get('subject')}, signed digest matches the file")
                breakdown['authenticode'] -= applied
                score -= applied
        # ---- teto para evidencia fraca ---------------------------------
        # Soma de sinais contextuais (imports, strings, dominios, mutex)
        # nunca deve, sozinha, levar a um veredito alto.
        _kinds = {s.get('kind') for s in suspicious_strings}
        hard_evidence = bool(
            known_hits
            or any(p.get('confidence') in ('high', 'medium') for p in persistence)
            or any(i.get('confidence') in ('high', 'medium') for i in injection)
            or any(c.get('confidence') == 'high' for c in credential_access)
            or any(s.get('confidence') == 'high' for s in shellcode)
            or (exec_resources and not is_installer)
            or overlay_kind == 'executable'
            or ({'antirecovery', 'lateral'} & _kinds)
            or (packing.get('is_packed') and not is_installer)
            or (packing.get('entrypoint_anomaly') and not is_installer)
        )
        structural_flags = bool(
            crypto_pts > 0
            or (anomalies and not is_installer)
            or (overlay_size > 0 and overlay_kind == 'unknown' and not is_installer)
        )
        if not hard_evidence:
            ceiling = 39 if structural_flags else 20
            if score > ceiling:
                reasons.append(
                    f"score capped {score:.0f}->{ceiling}: only contextual "
                    f"signals, no hard evidence")
                breakdown['cap_adjustment'] = float(ceiling) - score
                score = float(ceiling)
        if score >= 70:
            verdict = 'LIKELY_MALWARE'
        elif score >= 41:
            verdict = 'POSSIBLY_INFECTED' if (has_normal_base and has_anomaly) else 'SUSPICIOUS'
        elif score >= 21:
            verdict = 'SUSPICIOUS'
        else:
            verdict = 'NORMAL'
        if (packing.get('is_packed') and score < 41
                and not (persistence or injection or anti_debug or shellcode)):
            verdict = 'PACKED_PROGRAM'
        # ---- evidence_support (independent hard-evidence categories) ----
        evidence_support = 0
        # Known malware artifacts — each unique artifact counts (cap 3)
        if known_hits:
            evidence_support += min(len(known_hits), 3)
        # Behavioral indicators
        if any(p.get('confidence') in ('high', 'medium') for p in persistence):
            evidence_support += 1
        if any(i.get('confidence') in ('high', 'medium') for i in injection):
            evidence_support += 1
        if any(s.get('confidence') == 'high' for s in shellcode):
            evidence_support += 1
        if overlay_kind == 'executable':
            evidence_support += 1
        if exec_resources and not is_installer:
            evidence_support += 1
        if (n_urls + n_ips) >= 2 or n_network >= 5:
            evidence_support += 1
        # Behavioral strings — antirecovery/lateral/cmdline are strong signals
        behavior_kinds = {s.get('kind') for s in suspicious_strings}
        if 'antirecovery' in behavior_kinds:
            evidence_support += 1
        if 'lateral' in behavior_kinds:
            evidence_support += 1
        if 'cmdline' in behavior_kinds:
            evidence_support += 1
        # Structural anomalies (dropper indicators)
        tc = (analysis_results.get('re_context') or {}).get('toolchain') or {}
        if tc.get('truncated'):
            evidence_support += 1
        res_all = (analysis_results.get('re_context') or {}).get('resources') or []
        large_unknown_res = [
            r for r in res_all
            if r.get('size', 0) > 1024 * 1024
            and r.get('magic') in ('unknown', 'empty')
        ]
        if large_unknown_res:
            evidence_support += 1
        report = ThreatReport(
            verdict=verdict,
            score=round(score, 1),
            reasons=reasons,
            is_packed=packing.get('is_packed', False),
            packer_name=packing.get('packer_name'),
            crypto_detected=crypto,
            iocs=iocs,
            anomalous_sections=anomalies,
            overlay_size=overlay_size,
            overlay_kind=overlay_kind,
            entrypoint_anomaly=packing.get('entrypoint_anomaly', False),
            persistence_indicators=persistence,
            anti_debug_indicators=anti_debug,
            injection_indicators=injection,
            credential_access_indicators=credential_access,
            mining_indicators=mining,
            shellcode_indicators=shellcode,
            playbook_matches=[],
            mitre_techniques=sorted(mitre),
            notes=[],
            evidence_support=evidence_support,
            suspicious_strings=sorted(
                suspicious_strings,
                key=lambda x: x.get('kind') != 'known_malware')[:200],
            score_breakdown={k: round(v, 1) for k, v in breakdown.items()},
            authenticode=auth or None,
        )
        if getattr(self, 'enable_playbooks', True):
            try:
                threat_dict = asdict(report)
                threat_dict['capability_evidence'] = (
                    (analysis_results.get('re_context') or {})
                    .get('capability_evidence') or {})
                matches = self._match_playbooks(
                    threat_dict,
                    profile=getattr(self, 'profile', None))
                report.playbook_matches = [asdict(m) for m in matches]
                if matches:
                    top = matches[0]
                    logger.info(
                        f"Playbook match: {top.category} "
                        f"({top.confidence:.2f}) — signals: {', '.join(top.matched_signals[:4])}")
            except Exception as e:
                logger.warning(f"Playbook matching failed: {e}")
        return report

