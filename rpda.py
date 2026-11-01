import subprocess
import json
import re
import os
import sys
import time
from typing import List, Dict, Tuple, Set, Optional
from dataclasses import dataclass, field, asdict, is_dataclass
from enum import Enum
from collections import defaultdict, deque
import hashlib
import logging
from pathlib import Path
import zlib
import argparse
import math
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('reverse_analysis.log', encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)
class VulnerabilityType(Enum):
    BUFFER_OVERFLOW = "Buffer Overflow"
    FORMAT_STRING = "Format String Vulnerability"
    INTEGER_OVERFLOW = "Integer Overflow"
    MEMORY_LEAK = "Memory Leak"
    CODE_EXECUTION = "Code Execution Vulnerability"
    INJECTION = "Injection Vulnerability"
    UNINITIALIZED_VAR = "Uninitialized Variable Usage"
    NULL_POINTER = "Null Pointer Dereference"
    PATH_TRAVERSAL = "Path Traversal"
    COMMAND_INJECTION = "Command Injection"
    XSS = "Cross-Site Scripting"
    SQL_INJECTION = "SQL Injection"
    WEAK_CRYPTO = "Weak Cryptography"
    HARD_CREDENTIALS = "Hardcoded Credentials"
    MISCONFIGURATION = "Configuration Issue"
    USE_AFTER_FREE = "Use After Free"
    DOUBLE_FREE = "Double Free"
    UNKNOWN = "Unknown Vulnerability"
@dataclass
class Vulnerability:
    type: VulnerabilityType
    function_name: str
    line_number: int
    line_content: str
    confidence: float
    description: str
    remediation: str
    context_notes: List[str] = field(default_factory=list)
    taint_flow: Optional[str] = None
    severity: float = 0.0
@dataclass
class FunctionAnalysis:
    name: str
    address: str
    size: int
    complexity: int
    vulnerabilities: List[Vulnerability]
    code_lines: List[str]
    imports: List[str]
    exports: List[str]
    basic_blocks: int
    calls: List[str]
    decompiler_used: str = "unknown"
    reachable: bool = True
    params: List[str] = field(default_factory=list)
@dataclass
class ThreatReport:
    verdict: str               # NORMAL | SUSPICIOUS | LIKELY_MALWARE | POSSIBLY_INFECTED | PACKED_PROGRAM
    score: float               # 0..100
    reasons: List[str]
    is_packed: bool
    packer_name: Optional[str] = None
    crypto_detected: List[Dict] = field(default_factory=list)
    iocs: Dict = field(default_factory=dict)
    anomalous_sections: List[Dict] = field(default_factory=list)
    overlay_size: int = 0
    entrypoint_anomaly: bool = False
    persistence_indicators: List[Dict] = field(default_factory=list)
    anti_debug_indicators: List[Dict] = field(default_factory=list)
    injection_indicators: List[Dict] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
SINK_SEMANTICS: Dict[str, Dict] = {
    'strcpy':   {'dst_arg': 0, 'src_arg': 1, 'check': 'unbounded_src'},
    'strcat':   {'dst_arg': 0, 'src_arg': 1, 'check': 'unbounded_src'},
    'sprintf':  {'dst_arg': 0, 'fmt_arg': 1, 'check': 'format_string'},
    'gets':     {'dst_arg': 0, 'check': 'unbounded_input'},
    'memcpy':   {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'unbounded_len'},
    'memmove':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'unbounded_len'},
    'strncpy':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'strlcpy':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'strncat':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'snprintf': {'dst_arg': 0, 'len_arg': 1, 'fmt_arg': 2, 'check': 'safe'},
    'vsnprintf': {'dst_arg': 0, 'len_arg': 1, 'fmt_arg': 2, 'check': 'safe'},
    'system':   {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'popen':    {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'execve':   {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'open':     {'path_arg': 0, 'check': 'tainted_path'},
    'fopen':    {'path_arg': 0, 'check': 'tainted_path'},
    'sqlite3_exec': {'sql_arg': 1, 'check': 'tainted_sql'},
}
# ---------------------------------------------------------------------------
# A2 — Assinaturas de constantes crypto (hex)
# ---------------------------------------------------------------------------
CRYPTO_HEX_PATTERNS = [
    ('AES S-box',               '637c777bf26b6fc5'),
    ('AES inverse S-box',       '52096ad53036a538'),
    ('TEA delta (LE)',          'b979379e'),
    ('TEA delta (BE)',          '9e3779b9'),
    ('TEA negated delta (LE)',  '4788c861'),
    ('TEA negated delta (BE)',  '61c88647'),
    ('MD5 IV-A (LE)',           '01234567'),
    ('MD5 IV-B (LE)',           '89abcdef'),
    ('SHA256 IV-h0 (LE)',       '67e6096a'),
    ('SHA256 IV-h1 (LE)',       '85ae67bb'),
    ('SHA256 IV-h2 (LE)',       '72f36e3c'),
    ('SHA256 IV-h3 (LE)',       '3af54fa5'),
    ('CRC32 polynomial',        'edb88320'),
]
CRYPTO_STRING_PATTERNS = [
    ('ChaCha20',      'expand 32-byte k'),
    ('Salsa20',       'expand 32-byte'),
    ('Base64',        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'),
    ('Base64 URL',    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'),
]
# ---------------------------------------------------------------------------
# A6 — Indicadores de comportamento (persistence / anti-debug / injection)
# ---------------------------------------------------------------------------
PERSISTENCE_PATTERNS = [
    (r'(?i)CurrentVersion\\+Run',                'Registry Run key',    'T1547.001'),
    (r'(?i)CurrentVersion\\+RunOnce',            'Registry RunOnce',    'T1547.001'),
    (r'(?i)Winlogon\\+Userinit',                 'Winlogon Userinit',   'T1547.004'),
    (r'(?i)Winlogon\\+Shell',                    'Winlogon Shell',      'T1547.004'),
    (r'(?i)schtasks',                            'Scheduled tasks',     'T1053.005'),
    (r'(?i)TaskScheduler',                       'Task Scheduler',      'T1053.005'),
    (r'(?i)/etc/cron',                           'Cron',                'T1053.003'),
    (r'(?i)systemd/.*\.service',                 'Systemd service',     'T1543.002'),
    (r'(?i)/etc/init\.d',                        'Init.d',              'T1543.002'),
    (r'(?i)\.bashrc',                            'bashrc',              'T1546.004'),
    (r'(?i)Start Menu\\+Programs\\+Startup',     'Startup folder',      'T1547.001'),
]
ANTI_DEBUG_PATTERNS = [
    (r'(?i)\bIsDebuggerPresent\b',          'IsDebuggerPresent',      'T1622'),
    (r'(?i)\bCheckRemoteDebuggerPresent\b',  'CheckRemoteDebugger',    'T1622'),
    (r'(?i)\bNtQueryInformationProcess\b',   'NtQueryInformation',     'T1622'),
    (r'(?i)\bptrace\b',                      'ptrace',                 'T1622'),
    (r'(?i)\bOutputDebugString\b',           'OutputDebugString',      'T1622'),
    (r'(?i)\bVMware\b',                      'VMware detection',       'T1497.001'),
    (r'(?i)\bVirtualBox\b',                  'VirtualBox detection',   'T1497.001'),
    (r'(?i)\bVBoxService\b',                 'VBoxService',            'T1497.001'),
    (r'(?i)\bQEMU\b',                        'QEMU detection',         'T1497.001'),
    (r'(?i)\bhypervisor\b',                  'Hypervisor detection',   'T1497.001'),
]
INJECTION_APIS = {
    'OpenProcess':           'T1055',
    'VirtualAllocEx':        'T1055.002',
    'WriteProcessMemory':    'T1055.002',
    'CreateRemoteThread':    'T1055.002',
    'NtCreateThreadEx':      'T1055.002',
    'QueueUserAPC':          'T1055.004',
    'SetThreadContext':      'T1055.003',
    'NtUnmapViewOfSection':  'T1055.012',
    'process_vm_writev':     'T1055',
}
def _normalize_to_dict(obj):
    """Normaliza dataclass/Enum em dict JSON-safe (usado pelo delta)."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: _normalize_to_dict(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): _normalize_to_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_normalize_to_dict(x) for x in obj]
    return str(obj)
class ReverseEngineerAnalyzer:
    def __init__(self, binary_path: str, output_dir: str = "./analysis_output"):
        self.binary_path = binary_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        if not self._check_radare2():
            raise Exception("Radare2 não encontrado. Por favor, instale o Radare2.")
        self.r2 = None
        self._connect_to_radare2()
        self.analysis_timeout = 60
        self.max_functions = 1000
        self.vulnerability_patterns = self._load_vulnerability_patterns()
        self.security_rules = self._load_security_rules()
        self._decompiler_chain = self._detect_available_decompilers()
        logger.info(f"Cadeia de decompilação detectada: {self._decompiler_chain}")
        self.mitigations = self._get_mitigations()
        logger.info(f"Mitigações detectadas: {self.mitigations}")
        self._layout_cache: Dict[str, Dict] = {}
        self._taint_map: Dict[str, Dict] = {}
        self._params_cache: Dict[str, List[str]] = {}
        self._decompiler_calls_cache: Dict[str, Dict[str, Set[str]]] = {}
        self._call_graph: Dict[str, Dict[str, Set[str]]] = {'forward': {}, 'reverse': {}}
        self._reachable: Set[str] = set()
        logger.info(f"Inicializando análise para: {binary_path}")
        self.resume_min_confidence = 0.70
        self.resume_max_findings = 30
        self.resume_max_code_lines = 300
        self.enable_threat_classification = True
    def _check_radare2(self) -> bool:
        try:
            import shutil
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
                self.r2 = r2pipe.open(self.binary_path, ['-e', 'bin.relocs.apply=true'])
                logger.info("Conectado ao Radare2 via r2pipe")
            except ImportError:
                logger.warning("Pacote 'r2pipe' não encontrado; usando r2mini")
                import r2mini
                self.r2 = r2mini.open(self.binary_path, ['-e', 'bin.relocs.apply=true'])
                logger.info("Conectado via r2mini (fallback)")
        except Exception as e:
            logger.error(f"Erro ao conectar ao Radare2: {e}")
            raise Exception("Falha ao conectar ao Radare2")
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
    # ------------------------------------------------------------------
    # A1 — Mitigações
    # ------------------------------------------------------------------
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
    # ------------------------------------------------------------------
    # A2 — Stack layout
    # ------------------------------------------------------------------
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
            logger.debug(f"Falha ao obter stack layout de {addr}: {e}")
        self._layout_cache[addr] = layout
        return layout
    # ------------------------------------------------------------------
    # A2 — Semântica de sink
    # ------------------------------------------------------------------
    def _analyze_sink_semantics(self, sink_name, args, code_lines, line_idx, layout, taint_info):
        notes, delta = [], 0.0
        key = sink_name.lower()
        sem = SINK_SEMANTICS.get(key)
        if not sem:
            return delta, notes
        if not layout:
            notes.append("semântica limitada: stack layout indisponível")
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
                        notes.append(f"buffer destino '{dst_name}' tem {dst_size} bytes")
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
                        notes.append(f"origem literal ({lit_len}B) cabe no destino ({dst_size}B)")
                    else:
                        delta += 0.25
                        notes.append(f"origem literal ({lit_len}B) MAIOR que destino ({dst_size}B)")
                else:
                    delta -= 0.15
                    notes.append("origem é string literal")
            else:
                if self._is_tainted_expression(src_expr, tainted_vars):
                    if dst_size:
                        delta += 0.1
                        notes.append(f"origem tainted em buffer de {dst_size}B")
                if dst_size and any(s in context_nearby for s in ('snprintf', 'strncpy', 'strlcpy')):
                    delta -= 0.2
                    notes.append("sanitizador encontrado na vizinhança")
        elif key in ('sprintf', 'snprintf', 'vsnprintf'):
            fmt_idx = sem.get('fmt_arg', 1 if key == 'sprintf' else 2)
            if fmt_idx >= len(args):
                return delta, notes
            fmt_expr = args[fmt_idx].strip()
            is_lit = bool(re.match(r'^["\']', fmt_expr))
            if not is_lit:
                if self._has_format_specifiers_in_binary():
                    delta += 0.3
                    notes.append(f"{key} com formato não-literal; binário contém %n")
                else:
                    delta += 0.15
                    notes.append(f"{key} com formato não-literal (potencial format string)")
            elif '%n' in fmt_expr:
                delta += 0.4
                notes.append(f"{key} com '%n' literal no formato (write-what-where)")
            elif not re.search(r'%[-+ #0]*[0-9.*]*[sdixpu]', fmt_expr):
                delta -= 0.7
                notes.append(f"{key} com formato puramente literal (sem specifiers)")
            else:
                delta -= 0.15
                notes.append(f"{key} com formato literal e specifiers, mas sem %n")
            if key == 'sprintf' and dst_size:
                delta += 0.05
                notes.append(f"sprintf (sem limite) em buffer de {dst_size}B")
            elif key in ('snprintf', 'vsnprintf'):
                delta -= 0.1
                notes.append(f"{key} com limite de tamanho")
        elif key in ('memcpy', 'memmove'):
            len_idx = sem.get('len_arg', 2)
            len_expr = args[len_idx].strip() if len_idx < len(args) else ''
            is_const = bool(re.match(r'^\d+$', len_expr))
            if is_const and dst_size:
                n = int(len_expr)
                if n <= dst_size:
                    delta -= 0.35
                    notes.append(f"{key} tamanho {n} <= destino {dst_size}")
                else:
                    delta += 0.35
                    notes.append(f"{key} tamanho {n} > destino {dst_size} (overflow direto)")
            elif dst_size and not is_const:
                delta += 0.15
                notes.append(f"{key} com tamanho variável em destino de {dst_size}B")
                if self._is_tainted_expression(len_expr, tainted_vars):
                    delta += 0.1
                    notes.append(f"tamanho do {key} é tainted")
        elif key in ('system', 'popen', 'execve'):
            cmd_idx = sem.get('cmd_arg', 0)
            cmd_expr = args[cmd_idx].strip() if cmd_idx < len(args) else ''
            is_lit = bool(re.match(r'^["\']', cmd_expr))
            if is_lit:
                delta -= 0.4
                notes.append(f"{key} com comando literal")
            else:
                delta += 0.15
                notes.append(f"{key} com comando não-literal")
                if self._is_tainted_expression(cmd_expr, tainted_vars):
                    delta += 0.15
                    notes.append(f"comando a {key} é tainted")
        elif key in ('open', 'fopen'):
            path_idx = sem.get('path_arg', 0)
            path_expr = args[path_idx].strip() if path_idx < len(args) else ''
            is_lit = bool(re.match(r'^["\']', path_expr))
            if is_lit:
                delta -= 0.3
                notes.append(f"{key} caminho literal")
            else:
                delta += 0.1
                notes.append(f"{key} caminho não-literal")
        elif key == 'sqlite3_exec':
            sql_idx = sem.get('sql_arg', 1)
            sql_expr = args[sql_idx].strip() if sql_idx < len(args) else ''
            if not re.match(r'^["\']', sql_expr) and self._is_tainted_expression(sql_expr, tainted_vars):
                delta += 0.2
                notes.append("SQL tainted")
        return delta, notes
    # ------------------------------------------------------------------
    # A1+A2 — Severidade
    # ------------------------------------------------------------------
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
            VulnerabilityType.UNKNOWN: 3.0,
        }
        sev = base_impact.get(vuln_type, 3.0)
        if confidence < 0.5:
            sev *= 0.5
        elif confidence < 0.7:
            sev *= 0.75
        if taint_flow and 'NÃO sanitizado' in taint_flow:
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
    # ------------------------------------------------------------------
    # Format specifiers no binário (cache)
    # ------------------------------------------------------------------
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
    # ------------------------------------------------------------------
    # UAF / double-free intraprocedural
    # ------------------------------------------------------------------
    def _detect_memory_safety(self, function_name, code_lines, layout=None):
        if layout is None:
            layout = {}
        vulns = []
        freed = {}
        reassigned = set()
        free_funcs = ('free', 'cfree', 'kfree', 'g_free', 'operator delete')
        for i, line in enumerate(code_lines):
            for cname, args in self._extract_calls_from_line(line):
                if cname.lower() not in free_funcs:
                    continue
                for arg in args:
                    m = re.match(r'^\s*&?\s*\(?\s*(?:[A-Za-z_]\w*\s*\*+\s*)?([A-Za-z_]\w*)', arg)
                    if not m:
                        continue
                    var = m.group(1)
                    if var in freed and var not in reassigned:
                        v = Vulnerability(
                            type=VulnerabilityType.DOUBLE_FREE,
                            function_name=function_name,
                            line_number=i + 1,
                            line_content=line,
                            confidence=0.85,
                            description=f"double-free de '{var}' (primeiro free na linha {freed[var]})",
                            remediation="Zerar o ponteiro após free(); verificar antes de liberar novamente",
                            context_notes=[f"primeiro free na linha {freed[var]}"],
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulns.append(v)
                    else:
                        freed[var] = i + 1
                        reassigned.discard(var)
            for var in list(freed.keys()):
                if re.match(r'^\s*(?:[A-Za-z_]\w*[\s\*]+)?' + re.escape(var) +
                            r'\s*(?:=|\+=|-=|\*=|/=)\s*[^=]', line):
                    reassigned.add(var)
            for var, freed_line in freed.items():
                if var in reassigned or freed_line == i + 1:
                    continue
                is_refree = False
                for cname, args in self._extract_calls_from_line(line):
                    if cname.lower() in free_funcs:
                        if any(re.search(r'\b' + re.escape(var) + r'\b', a) for a in args):
                            is_refree = True
                            break
                if is_refree:
                    continue
                if re.search(r'\b' + re.escape(var) + r'\b', line):
                    if line.strip().startswith(('//', '/*', '*')):
                        continue
                    v = Vulnerability(
                        type=VulnerabilityType.USE_AFTER_FREE,
                        function_name=function_name,
                        line_number=i + 1,
                        line_content=line,
                        confidence=0.75,
                        description=f"possível use-after-free de '{var}' (free na linha {freed_line})",
                        remediation="Zerar o ponteiro após free() e nunca usar depois",
                        context_notes=[f"free na linha {freed_line}"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                    reassigned.add(var)
        return vulns
    # ------------------------------------------------------------------
    # Assinatura e fuzz harness
    # ------------------------------------------------------------------
    def _extract_function_signature(self, code_lines):
        for line in code_lines[:20]:
            m = re.search(
                r'^\s*([A-Za-z_][\w\s\*]*?)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{?\s*$',
                line)
            if m:
                return m.group(1).strip(), m.group(2), m.group(3).strip()
        return None
    def _generate_fuzz_harnesses(self, analysis_results, out_dir=None, min_conf=0.8):
        out_dir = Path(out_dir) if out_dir else (self.output_dir / "harnesses")
        out_dir.mkdir(exist_ok=True)
        generated = []
        for func in analysis_results.get('functions', []):
            is_dc = is_dataclass(func)
            name = func.name if is_dc else func.get('name', '')
            addr = func.address if is_dc else func.get('address', '0x0')
            code = func.code_lines if is_dc else func.get('code_lines', [])
            vulns = func.vulnerabilities if is_dc else func.get('vulnerabilities', [])
            reachable = func.reachable if is_dc else func.get('reachable', True)
            if not reachable or not code:
                continue
            high = []
            for v in vulns:
                vd = asdict(v) if is_dataclass(v) else v
                if vd.get('confidence', 0) >= min_conf:
                    high.append(vd)
            if not high:
                continue
            sig = self._extract_function_signature(code)
            if not sig:
                continue
            ret_type, fname, params_str = sig
            if not params_str or params_str.strip() in ('void', ''):
                continue
            params = self._split_args(params_str)
            args_call = []
            for p in params:
                pc = p.strip()
                if '*' in pc or '[' in pc:
                    args_call.append('buf')
                else:
                    args_call.append('0')
            if not args_call:
                continue
            vuln_types = ', '.join(sorted(set(v['type'] for v in high)))
            addr_safe = addr.replace('0x', '').replace('sym.', '')
            harness_name = f"harness_{fname}_{addr_safe}.c"
            harness_path = out_dir / harness_name
            bin_name = harness_name[:-2]
            src = f"""// Generated by rpda — fuzzing harness
// Target   : {fname} @ {addr}
// Achados  : {vuln_types}
//
// Compilar:
//   gcc -fsanitize=address,undefined -g -O1 -o {bin_name} {harness_name} <objeto>
// Fuzz:
//   mkdir in out; echo seed > in/a
//   afl-fuzz -i in -o out ./{bin_name} @@
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern {ret_type} {fname}({params_str});
int main(int argc, char **argv) {{
    if (argc < 2) {{
        fprintf(stderr, "Uso: %s <input_file>\\n", argv[0]);
        return 1;
    }}
    FILE *f = fopen(argv[1], "rb");
    if (!f) {{ perror("fopen"); return 1; }}
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) {{ fclose(f); return 1; }}
    if (sz > 1024 * 1024) sz = 1024 * 1024;
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {{ fclose(f); return 1; }}
    size_t n = fread(buf, 1, (size_t)sz, f);
    buf[n] = 0;
    fclose(f);
    {fname}({', '.join(args_call)});
    free(buf);
    return 0;
}}
"""
            try:
                harness_path.write_text(src, encoding='utf-8')
                generated.append(str(harness_path))
            except Exception as e:
                logger.warning(f"Falha ao gerar harness para {fname}: {e}")
        return generated
    # ------------------------------------------------------------------
    # Delta
    # ------------------------------------------------------------------
    @staticmethod
    def _finding_identity(vd: dict) -> str:
        snippet = re.sub(r'\s+', ' ', (vd.get('line_content') or '').strip())
        snippet = re.sub(r'0x[0-9a-fA-F]+', '0xADDR', snippet)
        snippet = re.sub(r'\b\d+\b', 'N', snippet)
        key = (vd.get('function_name') or '') + '|' + \
              (vd.get('type') or '') + '|' + snippet
        return hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]
    def compare_analyses(self, baseline_path, current_results):
        baseline = json.loads(Path(baseline_path).read_text(encoding='utf-8'))
        def collect(results):
            out = {}
            for f in results.get('functions', []):
                if is_dataclass(f):
                    f = asdict(f)
                fname = f.get('name', '')
                for v in f.get('vulnerabilities', []):
                    if is_dataclass(v):
                        v = asdict(v)
                    if v.get('confidence', 0) < 0.5:
                        continue
                    ident = self._finding_identity(v)
                    out[ident] = {
                        'function': fname,
                        'type': v.get('type'),
                        'confidence': v.get('confidence'),
                        'severity': v.get('severity'),
                        'line': v.get('line_number'),
                        'snippet': (v.get('line_content') or '')[:100],
                    }
            return out
        curr_normalized = current_results if isinstance(current_results, dict) \
            else _normalize_to_dict(current_results)
        base = collect(baseline)
        curr = collect(curr_normalized)
        new = [curr[k] for k in curr if k not in base]
        fixed = [base[k] for k in base if k not in curr]
        same = [curr[k] for k in curr if k in base]
        return {
            'new': new, 'fixed': fixed, 'same': same,
            'summary': {
                'baseline_total': len(base),
                'current_total': len(curr),
                'new': len(new),
                'fixed': len(fixed),
                'unchanged': len(same),
            },
        }
    # ------------------------------------------------------------------
    # Patterns / rules
    # ------------------------------------------------------------------
    def _load_vulnerability_patterns(self) -> Dict:
        return {
            'strcpy': {'pattern': r'\bstrcpy\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'Uso de strcpy pode causar buffer overflow',
                       'remediation': 'Substituir por strncpy ou strlcpy'},
            'strcat': {'pattern': r'\bstrcat\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'Uso de strcat pode causar buffer overflow',
                       'remediation': 'Substituir por strlcat ou snprintf'},
            'sprintf': {'pattern': r'\bsprintf\s*\(', 'type': VulnerabilityType.FORMAT_STRING,
                        'description': 'Uso de sprintf pode causar format string vulnerability',
                        'remediation': 'Substituir por snprintf'},
            'gets': {'pattern': r'\bgets\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                     'description': 'Uso de gets é perigoso',
                     'remediation': 'Substituir por fgets'},
            'scanf': {'pattern': r'\bscanf\s*\([^)]*%s', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                      'description': 'Uso de scanf com %s',
                      'remediation': 'Substituir por fscanf com limite'},
            'memcpy': {'pattern': r'\bmemcpy\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'Uso de memcpy com tamanho potencialmente não-validado',
                       'remediation': 'Verificar dest_size >= src_size antes de copiar'},
            'alloca': {'pattern': r'\balloca\s*\(', 'type': VulnerabilityType.MEMORY_LEAK,
                       'description': 'Uso de alloca',
                       'remediation': 'Substituir por malloc'},
            'vsnprintf': {'pattern': r'\bvsnprintf\s*\(', 'type': VulnerabilityType.FORMAT_STRING,
                          'description': 'vsnprintf pode ser mal usado',
                          'remediation': 'Verificar retorno'},
            'strncat': {'pattern': r'\bstrncat\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                        'description': 'strncat mal usado',
                        'remediation': 'Verificar limites'},
            'printf_fmt': {'pattern': r'\bprintf\s*\(\s*[A-Za-z_]\w*\s*[,)]',
                           'type': VulnerabilityType.FORMAT_STRING,
                           'description': 'printf com formato não-literal (format string)',
                           'remediation': 'Usar printf("%s", var) em vez de printf(var)'},
            'fprintf_fmt': {'pattern': r'\bfprintf\s*\(\s*[^,]+,\s*[A-Za-z_]\w*\s*[,)]',
                            'type': VulnerabilityType.FORMAT_STRING,
                            'description': 'fprintf com formato não-literal',
                            'remediation': 'Usar fprintf(stream, "%s", var)'},
            'popen_cmd': {'pattern': r'\bpopen\s*\(', 'type': VulnerabilityType.COMMAND_INJECTION,
                          'description': 'popen com comando potencialmente controlável',
                          'remediation': 'Usar execve com argv separado'},
            'malloc': {'pattern': r'\bmalloc\s*\([^)]*[^0-9]([0-9]+)[^0-9]*\)',
                       'type': VulnerabilityType.INTEGER_OVERFLOW,
                       'description': 'Potencial overflow em malloc',
                       'remediation': 'Verificar tamanho'},
            'open': {'pattern': r'\bopen\s*\([^)]*[^a-zA-Z0-9_][^)]*\)',
                     'type': VulnerabilityType.PATH_TRAVERSAL,
                     'description': 'Potencial path traversal',
                     'remediation': 'Validar caminhos'},
            'system': {'pattern': r'\bsystem\s*\(', 'type': VulnerabilityType.COMMAND_INJECTION,
                       'description': 'system pode causar command injection',
                       'remediation': 'Usar execve'},
            'sqlite3_exec': {'pattern': r'\bsqlite3_exec\s*\(', 'type': VulnerabilityType.SQL_INJECTION,
                             'description': 'Potencial SQL injection',
                             'remediation': 'Usar prepared statements'},
            'password': {'pattern': r'password\s*=\s*["\'][^"\']*["\']',
                         'type': VulnerabilityType.HARD_CREDENTIALS,
                         'description': 'Credencial hardcoded',
                         'remediation': 'Usar variáveis de ambiente'},
            'passwd': {'pattern': r'passwd\s*=\s*["\'][^"\']*["\']',
                       'type': VulnerabilityType.HARD_CREDENTIALS,
                       'description': 'Credencial hardcoded',
                       'remediation': 'Usar variáveis de ambiente'},
            'admin': {'pattern': r'admin\s*=\s*["\'][^"\']*["\']',
                      'type': VulnerabilityType.HARD_CREDENTIALS,
                      'description': 'Credencial hardcoded',
                      'remediation': 'Usar variáveis de ambiente'},
        }
    def _load_security_rules(self) -> Dict:
        return {
            'complexity_threshold': 10,
            'dangerous_calls': [
                'system', 'exec', 'fork', 'execve', 'shell', 'popen', 'open', 'read',
                'write', 'delete', 'remove', 'rename', 'chmod', 'chown',
                'socket', 'connect', 'bind', 'listen', 'accept'
            ],
            'memory_allocation_patterns': [
                'malloc', 'calloc', 'realloc', 'alloca', 'new', 'delete'
            ],
            'validation_keywords': [
                'strlen', 'sizeof', 'strnlen', 'if (', 'if(', 'assert',
                'bounds', 'validate', 'sanitize', 'check', '< sizeof',
                '<= sizeof', 'snprintf', 'strncpy', 'strlcpy', 'strlcat',
            ],
            'taint_sources': [
                'argv', 'getenv', 'recv', 'recvfrom', 'read(', 'fgets',
                'scanf', 'fscanf', 'gets(', 'fread',
            ],
            'sanitizers': [
                'strlen', 'strnlen', 'sizeof', 'snprintf', 'vsnprintf',
                'strncpy', 'strlcpy', 'strlcat', 'strncat', 'memcpy_s',
                'memset_s', 'strcpy_s', 'sprintf_s',
            ],
        }
    def _execute_radare2_command(self, command: str, timeout: int = 30) -> str:
        try:
            if self.r2 is None:
                self._connect_to_radare2()
            return self.r2.cmd(command)
        except Exception as e:
            logger.error(f"Erro em comando r2 '{command}': {e}")
            return ""
    def _normalize_line(self, line: str) -> str:
        if not line:
            return line
        line = re.sub(r'\b__\w+?_', '', line)
        line = re.sub(r'(?<![\w])_([A-Za-z]\w*)', r'\1', line)
        line = re.sub(
            r'\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?'
            r'[A-Za-z_]\w*(?:\s*\*+\s*|\s+)(?=[A-Za-z_*\s])\)', '', line)
        line = re.sub(r'\(\s*\*\s*([A-Za-z_]\w*)\s*\)', r'\1', line)
        line = re.sub(r'\s*\(\s*', '(', line)
        line = re.sub(r'\s*\)\s*', ')', line)
        line = re.sub(r'\s*,\s*', ', ', line)
        line = re.sub(r'\s+', ' ', line).strip()
        return line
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
            logger.error(f"Erro decompilando {addr}: {e}")
            return "", "error"
    def _get_decompiled_code_and_ast(self, addr: str):
        ast = self._get_decompiled_ast(addr)
        code, decompiler_used = self._get_decompiled_code(addr)
        return code, ast, decompiler_used
    def _get_functions(self) -> List[Dict]:
        try:
            self._execute_radare2_command('aaaa')
            functions_json = self._execute_radare2_command('aflj')
            if functions_json:
                try:
                    functions = json.loads(functions_json)
                    return functions if isinstance(functions, list) else []
                except json.JSONDecodeError:
                    return []
            return []
        except Exception as e:
            logger.error(f"Erro ao obter funções: {e}")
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
    def _parse_function_code(self, code: str) -> List[str]:
        if not code:
            return []
        return [l.strip() for l in code.split('\n')
                if l.strip() and not l.strip().startswith(';')]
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
            raw = self._execute_radare2_command('agCj')
            if raw and raw.strip():
                data = json.loads(raw)
                edges = data.get('edges', []) if isinstance(data, dict) else []
                for edge in edges:
                    frm = edge.get('from') or edge.get('src')
                    to = edge.get('to') or edge.get('dst')
                    if frm is None or to is None:
                        continue
                    frm_s = hex(frm) if isinstance(frm, int) else str(frm)
                    to_s = hex(to) if isinstance(to, int) else str(to)
                    graph['forward'][frm_s].add(to_s)
                    graph['reverse'][to_s].add(frm_s)
        except Exception as e:
            logger.warning(f"agCj falhou ({e}); call graph vazio")
        return {'forward': dict(graph['forward']),
                'reverse': dict(graph['reverse'])}
    # ------------------------------------------------------------------
    # Reachability (fix: aceita dbg.main, sym.main, entry0, etc.)
    # ------------------------------------------------------------------
    def _compute_reachability(self, functions: List[Dict]) -> Set[str]:
        entries = set()
        by_name = {f.get('name'): f.get('addr') for f in functions}
        entry_re = re.compile(
            r'^(?:sym\.|dbg\.|imp\.|fcn\.|reloc\.)?'
            r'(main|_start|start|WinMain|wmain|entry0?|entry|init)$',
            re.IGNORECASE)
        for fname, faddr in by_name.items():
            if not fname or not faddr:
                continue
            if entry_re.match(fname):
                entries.add(faddr)
        # Entry point real (iAj)
        try:
            raw = self._execute_radare2_command('iAj')
            if raw:
                info = json.loads(raw)
                bin_info = info.get('bin', {}) if isinstance(info, dict) else {}
                entry = bin_info.get('entry') or bin_info.get('baddr')
                if entry:
                    entries.add(hex(entry) if isinstance(entry, int) else str(entry))
        except Exception:
            pass
        # Exportações
        try:
            raw = self._execute_radare2_command('iEj')
            if raw:
                exps = json.loads(raw)
                if isinstance(exps, list):
                    for e in exps:
                        if isinstance(e, dict):
                            v = e.get('vaddr') or e.get('addr')
                            if v is not None:
                                entries.add(hex(v) if isinstance(v, int) else str(v))
        except Exception:
            pass
        # Sanity: sem entry points reconhecidos → assume tudo alcançável
        if not entries:
            logger.warning("Nenhum entry point reconhecido; assumindo tudo alcançável")
            return {f.get('addr') for f in functions if f.get('addr')}
        reachable = set(entries)
        queue = deque(entries)
        while queue:
            cur = queue.popleft()
            for nxt in self._call_graph['forward'].get(cur, set()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)
        return reachable
    # ------------------------------------------------------------------
    # Taint intraprocedural
    # ------------------------------------------------------------------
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
            for src in self.security_rules['taint_sources']:
                if src.lower() in lowered:
                    m = re.match(
                        r'^\s*(?:[A-Za-z_]\w*[\s\*]+)?([A-Za-z_]\w*)\s*'
                        r'(?:=|\+=|-=|\*=|/=)\s*(.+)$', line)
                    if m:
                        lhs = m.group(1)
                        tainted_vars.add(lhs)
                        sources[lhs] = f"source '{src}' (linha {i+1})"
                    for var_m in re.finditer(r'\b([A-Za-z_]\w*)\b', line):
                        var = var_m.group(1)
                        if var not in ('if', 'else', 'while', 'for', 'return',
                                       'int', 'char', 'void', 'const', 'unsigned',
                                       'signed', 'long', 'short', 'float', 'double'):
                            if var not in tainted_vars:
                                tainted_vars.add(var)
                                sources[var] = f"source '{src}' (linha {i+1})"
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
        tainted_args = [a for a in args if self._is_tainted_expression(a, tainted_vars)]
        if not tainted_args:
            return base_confidence, None
        all_sanitized = True
        for arg in tainted_args:
            if not self._is_sanitized_expression(arg):
                found_unsanitized = True
                for var in tainted_vars:
                    if re.search(r'\b' + re.escape(var) + r'\b', arg) and var not in sanitized:
                        found_unsanitized = False
                        break
                if found_unsanitized:
                    all_sanitized = False
                    break
        if all_sanitized:
            new_conf = max(0.1, base_confidence - 0.25)
            notes.append(f"taint: arg tainted sanitizado antes de '{sink_name}'")
            flow_parts = []
            for arg in tainted_args:
                for var in tainted_vars:
                    if re.search(r'\b' + re.escape(var) + r'\b', arg):
                        flow_parts.append(f"{sources.get(var, '?')} -> {var} -> {sink_name} (sanitizado)")
                        break
            return new_conf, ("; ".join(flow_parts) if flow_parts else None)
        new_conf = min(1.0, base_confidence + 0.15)
        notes.append(f"taint: entrada externa alcança '{sink_name}' sem sanitização")
        flow_parts = []
        for arg in tainted_args:
            for var in tainted_vars:
                if re.search(r'\b' + re.escape(var) + r'\b', arg):
                    flow_parts.append(f"{sources.get(var, '?')} -> {var} -> {sink_name} (NÃO sanitizado)")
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
                notes.append("validação detectada nas linhas vizinhas")
            if any(kw.lower() in ctx for kw in self.security_rules['taint_sources']):
                base = min(1.0, base + 0.15)
                notes.append("entrada externa detectada perto do sink")
        return round(base, 2), notes
    def _detect_vulnerabilities_in_code(self, function_name, code_lines, ast=None,
                                        layout=None, func_addr=None):
        if layout is None:
            layout = {}
        vulnerabilities = []
        taint_info = self._taint_analysis(code_lines, ast)
        if func_addr:
            self._taint_map[func_addr] = taint_info
        normalized_lines = [self._normalize_line(l) for l in code_lines]
        for pname, pinfo in self.vulnerability_patterns.items():
            pattern = pinfo['pattern']
            vtype = pinfo['type']
            description = pinfo['description']
            remediation = pinfo['remediation']
            for i, line in enumerate(normalized_lines):
                if re.search(pattern, line, re.IGNORECASE):
                    context = self._get_context_window(code_lines, i)
                    confidence, notes = self._calculate_confidence(pattern, line, context)
                    flow = None
                    sink_call = None
                    for call_name, args in self._extract_calls_from_line(code_lines[i]):
                        if re.search(pattern, call_name, re.IGNORECASE):
                            confidence, flow = self._apply_taint_to_confidence(
                                confidence, call_name, args, taint_info, notes)
                            if flow:
                                notes.append(f"fluxo de dados: {flow}")
                            sink_call = (call_name, args)
                            break
                    if sink_call and sink_call[0].lower() in SINK_SEMANTICS:
                        delta, sem_notes = self._analyze_sink_semantics(
                            sink_call[0], sink_call[1], code_lines, i, layout, taint_info)
                        if delta:
                            confidence = round(max(0.05, min(1.0, confidence + delta)), 2)
                        notes.extend(sem_notes)
                    v = Vulnerability(
                        type=vtype, function_name=function_name,
                        line_number=i + 1, line_content=code_lines[i],
                        confidence=confidence, description=description,
                        remediation=remediation, context_notes=notes,
                        taint_flow=flow,
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, flow)
                    vulnerabilities.append(v)
        if ast:
            for call_name in self._extract_calls_from_ast(ast):
                matched = False
                for pname, pinfo in self.vulnerability_patterns.items():
                    if re.search(pinfo['pattern'], call_name, re.IGNORECASE):
                        v = Vulnerability(
                            type=pinfo['type'], function_name=function_name,
                            line_number=0, line_content=f"(via AST) chamada: {call_name}",
                            confidence=0.85,
                            description=f"{pinfo['description']} (via AST)",
                            remediation=pinfo['remediation'],
                            context_notes=["chamada extraída da AST"],
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulnerabilities.append(v)
                        matched = True
                        break
                if not matched and call_name in self.security_rules['dangerous_calls']:
                    v = Vulnerability(
                        type=VulnerabilityType.CODE_EXECUTION,
                        function_name=function_name, line_number=0,
                        line_content=f"(via AST) chamada perigosa: {call_name}",
                        confidence=0.7,
                        description=f"Chamada perigosa a {call_name} (via AST)",
                        remediation=f"Revisar uso de {call_name}",
                        context_notes=["chamada perigosa extraída da AST"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulnerabilities.append(v)
        self._check_complexity_and_security_issues(
            function_name, code_lines, vulnerabilities, taint_info, layout)
        # UAF / double-free intraprocedural
        mem_vulns = self._detect_memory_safety(function_name, code_lines, layout)
        vulnerabilities.extend(mem_vulns)
        return self._deduplicate_vulnerabilities(vulnerabilities)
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
                # FIX: só processar se a chamada for real (evita 'open' casar 'vuln_popen')
                calls_in_line = [c.lower() for c, _ in self._extract_calls_from_line(line)]
                if call.lower() not in calls_in_line:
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
                v = Vulnerability(
                    type=VulnerabilityType.CODE_EXECUTION,
                    function_name=function_name, line_number=i + 1,
                    line_content=line, confidence=confidence,
                    description=f"Uso de função potencialmente perigosa: {call}",
                    remediation=f"Evitar uso direto de {call}",
                    context_notes=notes, taint_flow=flow,
                )
                v.severity = self._compute_severity(v.type, v.confidence, flow)
                vulnerabilities.append(v)
        for pattern in self.security_rules['memory_allocation_patterns']:
            for i, line in enumerate(code_lines):
                if pattern in line.lower():
                    if 'malloc' in line.lower() or 'calloc' in line.lower():
                        confidence = 0.7 if 'malloc' in line.lower() else 0.6
                        v = Vulnerability(
                            type=VulnerabilityType.MEMORY_LEAK,
                            function_name=function_name, line_number=i + 1,
                            line_content=line, confidence=confidence,
                            description=f"Uso de alocação: {pattern}",
                            remediation="Verificar se a memória é liberada",
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulnerabilities.append(v)
    def _analyze_function(self, func_info) -> FunctionAnalysis:
        try:
            func_name = func_info.get('name', 'unknown')
            func_addr = func_info.get('addr', '0x0')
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
            logger.error(f"Erro analisando {func_info.get('name', '?')}: {e}")
            return FunctionAnalysis(
                name=func_info.get('name', 'unknown'),
                address=func_info.get('addr', '0x0'),
                size=0, complexity=0, vulnerabilities=[], code_lines=[],
                imports=[], exports=[], basic_blocks=0, calls=[],
                decompiler_used="error",
            )
    def _propagate_taint_interprocedural(self, analyzed_functions: List[FunctionAnalysis]) -> Dict:
        by_addr = {f.address: f for f in analyzed_functions}
        inter = {}
        for callee in analyzed_functions:
            callers = self._call_graph['reverse'].get(callee.address, set())
            if not callers:
                continue
            callee_params = callee.params
            if not callee_params:
                continue
            for caller_addr in callers:
                caller = by_addr.get(caller_addr)
                if not caller:
                    continue
                caller_taint = self._taint_map.get(caller.address, {})
                tainted = caller_taint.get('tainted_vars', set())
                if not tainted:
                    continue
                for i, line in enumerate(caller.code_lines):
                    for cname, args in self._extract_calls_from_line(line):
                        short_callee = callee.name.split('.')[-1].lower()
                        if cname.lower() != short_callee:
                            continue
                        for pos, arg in enumerate(args):
                            if pos < len(callee_params) and self._is_tainted_expression(arg, tainted):
                                inter.setdefault(callee.name, {})[pos] = {
                                    'from': caller.name,
                                    'arg': arg,
                                    'line': i + 1,
                                    'param': callee_params[pos],
                                }
        return inter
    def _rescore_with_context(self, analyzed_functions, inter_taint):
        for fa in analyzed_functions:
            fa.reachable = fa.address in self._reachable
            for v in fa.vulnerabilities:
                if not fa.reachable:
                    v.confidence = round(max(0.05, v.confidence - 0.2), 2)
                    v.severity = round(max(0.0, v.severity - 2.0), 1)
                    v.context_notes.append("função não alcançável a partir de entry points")
            if fa.name in inter_taint:
                for pos, info in inter_taint[fa.name].items():
                    param = info['param']
                    for v in fa.vulnerabilities:
                        if param and re.search(r'\b' + re.escape(param) + r'\b', v.line_content):
                            if not v.taint_flow:
                                v.taint_flow = (
                                    f"[interproc] {info['from']}(linha {info['line']}) "
                                    f"passa '{info['arg']}' -> param '{param}' -> {v.function_name}"
                                )
                                v.confidence = round(min(1.0, v.confidence + 0.15), 2)
                                v.severity = round(min(10.0, v.severity + 1.0), 1)
                                v.context_notes.append(
                                    f"taint interprocedural: parâmetro '{param}' recebe entrada "
                                    f"tainted de '{info['from']}'"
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
                        f"cross-decompiler: '{sink_name}' visto em {', '.join(dec_names)}"
                    )
                elif n_dec == 1:
                    v.confidence = round(max(0.05, v.confidence - 0.1), 2)
                    v.severity = round(max(0.0, v.severity - 0.5), 1)
                    v.context_notes.append(
                        f"cross-decompiler: '{sink_name}' visto apenas em {dec_names[0]}"
                    )
                else:
                    v.context_notes.append(
                        f"cross-decompiler: '{sink_name}' não confirmado em outros decompiladores"
                    )
    def _scan_interesting_strings(self) -> List[Dict]:
        findings = []
        try:
            raw = self._execute_radare2_command('izzj')
            strings = json.loads(raw) if raw else []
        except Exception:
            strings = []
        if not isinstance(strings, list):
            return findings
        patterns = {
            'shell': (r'(/bin/(sh|bash|dash)|bash -c|sh -c)', 'Referência a shell'),
            'sqlish': (r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\s+', 'String SQL'),
            'creds': (r'(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]', 'Possível credencial'),
            'format': (r'%[0-9]*[nsx]', 'Format specifier perigoso'),
            'paths': (r'(/etc/(passwd|shadow)|/tmp/|\.\./)', 'Caminho sensível'),
            'debug': (r'(?i)(debug|internal error|assert)', 'Marcador de debug'),
        }
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '')
            if not text:
                continue
            vaddr = s.get('vaddr')
            for kind, (pat, desc) in patterns.items():
                if re.search(pat, text):
                    refs_names = []
                    try:
                        raw_refs = self._execute_radare2_command(f'axtj @ {vaddr}')
                        refs = json.loads(raw_refs) if raw_refs else []
                        if isinstance(refs, list):
                            for r in refs[:5]:
                                nm = r.get('fcn_name') or r.get('name') or r.get('from')
                                if nm:
                                    refs_names.append(str(nm))
                    except Exception:
                        pass
                    findings.append({
                        'kind': kind,
                        'string': text[:200],
                        'vaddr': hex(vaddr) if isinstance(vaddr, int) else vaddr,
                        'description': desc,
                        'referenced_by': refs_names,
                    })
                    break
        return findings
    # =================================================================
    # A1 / A2 / A6 — Detecção de ameaça
    # =================================================================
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
    def _get_sections(self) -> List[Dict]:
        try:
            raw = self._execute_radare2_command('iSj')
            data = json.loads(raw) if raw else []
            return data if isinstance(data, list) else []
        except Exception:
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
    # ---------- A1: packing ----------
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
        high_entropy = []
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
            if ent is not None and ent > 7.2 and name.lower() not in ('.rodata', '.rdata', '.data'):
                high_entropy.append({'name': name, 'entropy': ent})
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
    # ---------- A2: crypto ----------
    def _detect_crypto_constants(self) -> List[Dict]:
        found: List[Dict] = []
        seen = set()
        for label, hexpat in CRYPTO_HEX_PATTERNS:
            addrs = self._search_hex_pattern(hexpat, max_hits=1)
            if addrs:
                algo = label.split()[0]
                if algo not in seen:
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
                if needle in text:
                    if algo not in seen:
                        seen.add(algo)
                        vaddr = s.get('vaddr')
                        found.append({
                            'algo': algo,
                            'addr': hex(vaddr) if isinstance(vaddr, int) else str(vaddr or '?'),
                            'pattern': needle[:30],
                        })
        return found
    # ---------- A6: IOCs ----------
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
        url_re = re.compile(r'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]+')
        domain_re = re.compile(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
            r'(?:com|net|org|io|ru|cn|info|top|xyz|online|tech|site|club|gov|edu|mil|int|co|me|tv|cc|tk|ml|ga|cf|gq)\b',
            re.IGNORECASE)
        email_re = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
        md5_re = re.compile(r'\b[0-9a-fA-F]{32}\b')
        sha1_re = re.compile(r'\b[0-9a-fA-F]{40}\b')
        sha256_re = re.compile(r'\b[0-9a-fA-F]{64}\b')
        mutex_re = re.compile(r'(?:Global|Local)\\[A-Za-z0-9_\-\\{}.]+')
        reg_re = re.compile(r'(?:SOFTWARE|SYSTEM|HKEY_[A-Z_]+)\\[A-Za-z0-9_\\{}. \-]{4,}')
        path_re = re.compile(
            r'(?:[A-Za-z]:\\|%(?:TEMP|APPDATA|USERPROFILE|SystemRoot|ProgramData)%)'
            r'[A-Za-z0-9_\\{}. \-]{4,}')
        FP_DOMAINS = {
            'example.com', 'test.com', 'localhost.com', 'schema.org', 'w3.org',
            'xml.org', 'json.org', 'apache.org', 'openssl.org', 'gnu.org',
            'kernel.org', 'python.org', 'golang.org', 'rust-lang.org',
            'microsoft.com', 'windows.com', 'apple.com',
        }
        for s in strings:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            if len(text) < 4:
                continue
            vaddr = s.get('vaddr')
            ah = hex(vaddr) if isinstance(vaddr, int) else str(vaddr or '?')
            for m in url_re.finditer(text):
                u = m.group(0)
                if u not in seen['urls']:
                    seen['urls'].add(u)
                    iocs['urls'].append({'value': u, 'addr': ah})
            for m in ip_re.finditer(text):
                ip = m.group(0)
                if ip in ('0.0.0.0', '127.0.0.1', '255.255.255.255'):
                    continue
                if ip not in seen['ips']:
                    seen['ips'].add(ip)
                    iocs['ips'].append({'value': ip, 'addr': ah})
            for m in domain_re.finditer(text):
                d = m.group(0).lower()
                if d in FP_DOMAINS or d in seen['domains']:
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
    # ---------- Overlay / anomalous sections ----------
    def _detect_overlay(self) -> int:
        try:
            sections = self._get_sections()
            if not sections:
                return 0
            try:
                file_size = os.path.getsize(self.binary_path)
            except Exception:
                file_size = 0
            if file_size <= 0:
                return 0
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
            return overlay if overlay > 64 else 0
        except Exception:
            return 0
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
    # =================================================================
    # A3/A4 — Cross-referência real: o indicador é USADO ou só está presente?
    # =================================================================
    def _check_api_referenced_by(self, api_name: str) -> Dict:
        """Retorna quem chama a API e se essas chamadas são alcançáveis."""
        result = {'imported': False, 'called_in': [], 'reachable_calls': []}
        try:
            raw = self._execute_radare2_command(f'is~{api_name}')
            if not raw:
                return result
            result['imported'] = True
            m = re.search(r'0x[0-9a-fA-F]+', raw)
            if not m:
                return result
            api_addr = m.group(0)
            raw2 = self._execute_radare2_command(f'axtj @ {api_addr}')
            if raw2:
                xrefs = json.loads(raw2)
                if isinstance(xrefs, list):
                    for r in xrefs:
                        if isinstance(r, dict):
                            fcn = r.get('fcn_addr')
                            fcn_name = r.get('fcn_name', '')
                            if fcn:
                                fcn_hex = hex(fcn) if isinstance(fcn, int) else str(fcn)
                                info = {'addr': fcn_hex, 'name': fcn_name}
                                result['called_in'].append(info)
                                if fcn_hex in self._reachable:
                                    result['reachable_calls'].append(info)
        except Exception:
            pass
        return result
    def _find_string_matches(self, strings_data: List[Dict],
                             pattern: str) -> List[Dict]:
        """Retorna todas as strings que casam o pattern, com vaddr."""
        matches = []
        for s in strings_data:
            if not isinstance(s, dict):
                continue
            text = s.get('string', '') or ''
            if re.search(pattern, text):
                matches.append({
                    'string': text[:200],
                    'vaddr': s.get('vaddr'),
                })
                if len(matches) >= 5:
                    break
        return matches
    def _check_refs_to_addr(self, vaddr) -> Tuple[List[Dict], List[Dict]]:
        """Retorna (refs, reachable_refs) para um endereço (string, etc.)."""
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
                        fcn_hex = hex(fcn) if isinstance(fcn, int) else str(fcn)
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
        """Converte presença de refs em nível de confiança."""
        if reachable:
            return 'high'
        if refs:
            return 'medium'
        return 'low'
    # ---------- Classificador ----------
    def _classify_threat(self, analysis_results: Dict) -> ThreatReport:
        packing = self._detect_packing()
        crypto = self._detect_crypto_constants()
        iocs = self._extract_iocs()
        imports_raw = analysis_results.get('import_export', {}).get('imports', [])
        imports_str = ' '.join(imports_raw).lower() if imports_raw else ''
        try:
            raw = self._execute_radare2_command('izzj')
            strings_data = json.loads(raw) if raw else []
        except Exception:
            strings_data = []
        all_strings = ' '.join(
            s.get('string', '') for s in strings_data
            if isinstance(s, dict)).lower()
        persistence, anti_debug, injection = [], [], []
        # Persistência: string → refs → confiança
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
        # Anti-debug/VM: tenta string (com refs) e API (com callers)
        for pat, desc, tid in ANTI_DEBUG_PATTERNS:
            # 1) API no imports + xrefs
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
            # 2) String (VMware, VirtualBox, etc.)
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
        # Injection: API + callers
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
        overlay = self._detect_overlay()
        anomalies = self._detect_anomalous_sections()
        score = 0.0
        reasons: List[str] = []
        mitre = set()
        if packing.get('is_packed'):
            score += 30
            reasons.append(f"packed: {packing.get('packer_name', 'unknown')}")
        if packing.get('entrypoint_anomaly'):
            score += 20
            reasons.append("entry point em seção anômala")
        if crypto:
            score += min(10, len(crypto) * 5)
            reasons.append(f"crypto: {', '.join(c['algo'] for c in crypto)}")
        n_urls = len(iocs.get('urls', []))
        n_ips = len(iocs.get('ips', []))
        n_domains = len(iocs.get('domains', []))
        if n_urls + n_ips + n_domains > 0:
            score += min(25, (n_urls + n_ips + n_domains) * 3)
            reasons.append(f"IOCs: {n_urls} URLs, {n_ips} IPs, {n_domains} domains")
        if iocs.get('mutexes'):
            score += 5
            reasons.append(f"mutexes: {len(iocs['mutexes'])}")
        def _weight(items):
            w = 0
            for it in items:
                c = it.get('confidence', 'low')
                w += {'high': 15, 'medium': 8, 'low': 3}[c]
            return w
        if persistence:
            score += min(35, _weight(persistence))
            reasons.append(
                f"persistence: {len(persistence)} "
                f"(alta: {sum(1 for p in persistence if p['confidence']=='high')})")
            for p in persistence:
                mitre.add(p['mitre'])
        if anti_debug:
            score += min(30, _weight(anti_debug))
            reasons.append(
                f"anti-debug/VM: {len(anti_debug)} "
                f"(alta: {sum(1 for a in anti_debug if a['confidence']=='high')})")
            for a in anti_debug:
                mitre.add(a['mitre'])
        if injection:
            score += min(35, _weight(injection))
            reasons.append(
                f"injection: {', '.join(i['api'] for i in injection)} "
                f"(alta: {sum(1 for i in injection if i['confidence']=='high')})")
            for i in injection:
                mitre.add(i['mitre'])
        if any(x in imports_str for x in ('createfile', 'writefile', 'fopen', 'fwrite')):
            score += 3
        if any(x in imports_str for x in ('socket', 'connect', 'send', 'recv',
                                          'winhttp', 'wininet', 'internetopen')):
            score += 5
            if n_urls + n_ips + n_domains > 0:
                score += 5
        if crypto and (n_urls > 0 or n_ips > 0):
            score += 15
            reasons.append("crypto + rede: possível C2")
        if overlay > 0:
            score += 10 if overlay > 1024 else 0
            reasons.append(f"overlay: {overlay} bytes")
        if anomalies:
            score += min(15, len(anomalies) * 5)
            reasons.append(f"seções anômalas: {len(anomalies)}")
        m = self.mitigations or {}
        if not m.get('pie') and not m.get('canary') and not m.get('nx'):
            score += 5
            reasons.append("sem mitigações modernas")
        normal_apis = ['printf', 'malloc', 'free', 'read', 'write', 'exit',
                       'strlen', 'memcpy', 'fopen', 'fwrite']
        n_normal = sum(1 for x in normal_apis if x in imports_str)
        has_normal_base = n_normal >= 3
        has_anomaly = overlay > 0 or bool(anomalies) or packing.get('entrypoint_anomaly', False)
        if score >= 70:
            verdict = 'LIKELY_MALWARE'
        elif score >= 41:
            verdict = 'POSSIBLY_INFECTED' if (has_normal_base and has_anomaly) else 'SUSPICIOUS'
        elif score >= 21:
            verdict = 'SUSPICIOUS'
        else:
            verdict = 'NORMAL'
        if (packing.get('is_packed') and score < 41
                and not (persistence or injection or anti_debug)):
            verdict = 'PACKED_PROGRAM'
        return ThreatReport(
            verdict=verdict,
            score=round(score, 1),
            reasons=reasons,
            is_packed=packing.get('is_packed', False),
            packer_name=packing.get('packer_name'),
            crypto_detected=crypto,
            iocs=iocs,
            anomalous_sections=anomalies,
            overlay_size=overlay,
            entrypoint_anomaly=packing.get('entrypoint_anomaly', False),
            persistence_indicators=persistence,
            anti_debug_indicators=anti_debug,
            injection_indicators=injection,
            mitre_techniques=sorted(mitre),
            notes=[],
        )
    # =================================================================
    # B1 — Geração de regra YARA
    # =================================================================
    def _generate_yara_rule(self, analysis_results: Dict,
                            name: Optional[str] = None) -> str:
        threat = analysis_results.get('threat_analysis') or {}
        bin_info = analysis_results.get('binary_info', {}) or {}
        binary_name = bin_info.get('name', 'unknown')
        if not name:
            safe = re.sub(r'[^A-Za-z0-9_]', '_', binary_name)
            name = f"rpda_{safe}"
        meta_lines = [
            '    meta:',
            '        author = "rpda"',
            f'        description = "Auto-generated by rpda for {binary_name}"',
            f'        verdict = "{threat.get("verdict", "UNKNOWN")}"',
            f'        score = "{threat.get("score", 0)}"',
        ]
        if threat.get('mitre_techniques'):
            meta_lines.append(
                f'        mitre = "{" ".join(threat["mitre_techniques"])}"')
        if threat.get('packer_name'):
            meta_lines.append(f'        packer = "{threat["packer_name"]}"')
        meta_lines.append(
            f'        date = "{time.strftime("%Y-%m-%d")}"')
        strings_block: List[str] = []
        strong_groups: List[str] = []
        weak_groups: List[str] = []
        crypto_group_used = False
        idx = 0
        iocs = threat.get('iocs', {}) or {}
        for url in iocs.get('urls', [])[:10]:
            v = url['value']
            if len(v) < 8:
                continue
            safe_v = v.replace('\\', '\\\\').replace('"', '\\"')
            strings_block.append(
                f'        $url_{idx} = "{safe_v}" ascii wide')
            idx += 1
        if any('$url_' in s for s in strings_block):
            strong_groups.append('$url_*')
        for mx in iocs.get('mutexes', [])[:8]:
            v = mx['value']
            safe_v = v.replace('\\', '\\\\').replace('"', '\\"')
            strings_block.append(
                f'        $mutex_{idx} = "{safe_v}" ascii wide')
            idx += 1
        if any('$mutex_' in s for s in strings_block):
            strong_groups.append('$mutex_*')
        for r in iocs.get('registry_paths', [])[:5]:
            v = r['value']
            if len(v) < 15:
                continue
            safe_v = v.replace('\\', '\\\\').replace('"', '\\"')
            strings_block.append(
                f'        $reg_{idx} = "{safe_v}" ascii wide')
            idx += 1
        if any('$reg_' in s for s in strings_block):
            strong_groups.append('$reg_*')
        for ip in iocs.get('ips', [])[:5]:
            strings_block.append(
                f'        $ip_{idx} = "{ip["value"]}" ascii')
            idx += 1
        if any('$ip_' in s for s in strings_block):
            weak_groups.append('$ip_*')
        for d in iocs.get('domains', [])[:8]:
            v = d['value']
            if len(v) < 6:
                continue
            strings_block.append(
                f'        $domain_{idx} = "{v}" ascii wide')
            idx += 1
        if any('$domain_' in s for s in strings_block):
            weak_groups.append('$domain_*')
        for c in threat.get('crypto_detected', [])[:4]:
            pat = c.get('pattern', '')
            if pat and len(pat) >= 8:
                strings_block.append(
                    f'        $crypto_{idx} = {{ {pat} }}')
                idx += 1
                crypto_group_used = True
        if idx == 0:
            header = [
                f'rule {name}',
                '{',
            ] + meta_lines + [
                '',
                '    // Sem strings IOCs únicas o suficiente.',
                '    // Sugestão: complementar manualmente com hex patterns',
                '    // extraídos do .text via `r2 -c "/x ..."`',
                '    condition:',
                '        false',
                '}',
            ]
            return '\n'.join(header) + '\n'
        condition_parts = []
        if strong_groups:
            condition_parts.append(' or '.join(f'any of ({g})' for g in strong_groups))
        if weak_groups:
            if len(weak_groups) >= 2:
                condition_parts.append('(2 of (' + ', '.join(weak_groups) + '))')
            else:
                condition_parts.append(f'(2 of ({weak_groups[0]}))')
        if crypto_group_used:
            if weak_groups:
                condition_parts.append(
                    f'(1 of ($crypto_*) and 2 of ({", ".join(weak_groups)}))')
            else:
                condition_parts.append('1 of ($crypto_*)')
        if not condition_parts:
            condition = 'any of them'
        else:
            condition = ' or '.join(condition_parts)
        rule_lines = [f'rule {name}', '{'] + meta_lines + [
            '',
            '    strings:',
        ] + strings_block + [
            '',
            '    condition:',
            f'        {condition}',
            '}',
        ]
        return '\n'.join(rule_lines) + '\n'
    def run_full_analysis(self) -> Dict:
        logger.info("Iniciando análise completa...")
        start_time = time.time()
        try:
            binary_info = self._get_binary_info()
            functions = self._get_functions()
            if not functions:
                logger.warning("Nenhuma função encontrada")
                return {'error': 'Nenhuma função encontrada'}
            self._call_graph = self._build_call_graph()
            n_edges = sum(len(v) for v in self._call_graph['forward'].values())
            logger.info(f"Grafo de chamadas: {n_edges} arestas")
            self._reachable = self._compute_reachability(functions)
            logger.info(f"Funções alcançáveis: {len(self._reachable)}")
            functions = functions[:self.max_functions]
            logger.info(f"Analisando {len(functions)} funções...")
            analyzed_functions = []
            for i, func in enumerate(functions):
                try:
                    if i % 10 == 0:
                        logger.info(f"[pass1] {i+1}/{len(functions)}: {func.get('name', '?')}")
                    analyzed_functions.append(self._analyze_function(func))
                except Exception as e:
                    logger.error(f"Erro analisando {i}: {e}")
                    continue
            logger.info("[pass2] propagando taint interprocedural (1 nível)...")
            inter_taint = self._propagate_taint_interprocedural(analyzed_functions)
            logger.info(f"[pass2] {len(inter_taint)} funções com params tainted")
            logger.info("[pass3] re-scoring (cross-decompiler + reachability)...")
            self._rescore_with_context(analyzed_functions, inter_taint)
            logger.info("Escaneando strings interessantes...")
            interesting_strings = self._scan_interesting_strings()
            logger.info(f"Strings interessantes: {len(interesting_strings)}")
            import_export_info = self._get_imports_and_exports()
            total_vulns = sum(len(f.vulnerabilities) for f in analyzed_functions)
            total_funcs = len(analyzed_functions)
            complex_funcs = [f for f in analyzed_functions if f.complexity > 20]
            vuln_funcs = [f for f in analyzed_functions if f.vulnerabilities]
            unreachable_vulns = sum(
                1 for f in analyzed_functions if not f.reachable
                for _ in f.vulnerabilities
            )
            analysis_results = {
                'binary_info': binary_info,
                'mitigations': self.mitigations,
                'import_export': import_export_info,
                'functions': analyzed_functions,
                'interesting_strings': interesting_strings,
                'statistics': {
                    'total_functions': total_funcs,
                    'total_vulnerabilities': total_vulns,
                    'complex_functions': len(complex_funcs),
                    'vulnerable_functions': len(vuln_funcs),
                    'unreachable_findings': unreachable_vulns,
                    'interesting_strings': len(interesting_strings),
                    'analysis_time_seconds': time.time() - start_time,
                },
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
            }
            logger.info(f"Concluído em {analysis_results['statistics']['analysis_time_seconds']:.2f}s")
            logger.info(f"Funções: {total_funcs} | Vulnerabilidades: {total_vulns}")
            logger.info(f"Funções complexas: {len(complex_funcs)} | Vulneráveis: {len(vuln_funcs)}")
            if unreachable_vulns:
                logger.info(f"Achados em funções não alcançáveis: {unreachable_vulns}")
            if getattr(self, 'enable_threat_classification', True):
                logger.info("Classificando ameaça (packing/crypto/IOC)...")
                try:
                    threat = self._classify_threat(analysis_results)
                    analysis_results['threat_analysis'] = asdict(threat)
                    logger.info(
                        f"Veredito: {threat.verdict} "
                        f"(score {threat.score:.1f}/100) — "
                        f"{'; '.join(threat.reasons[:3]) if threat.reasons else 'sem sinais'}"
                    )
                except Exception as e:
                    logger.warning(f"Falha na classificação de ameaça: {e}")
                    analysis_results['threat_analysis'] = None
            return analysis_results
        except Exception as e:
            logger.error(f"Erro na análise: {e}")
            return {'error': str(e)}
    def _get_imports_and_exports(self) -> Dict:
        try:
            imports = self._execute_radare2_command('ii')
            exports = self._execute_radare2_command('iE')
            return {
                'imports': imports.split('\n') if imports else [],
                'exports': exports.split('\n') if exports else []
            }
        except Exception as e:
            logger.error(f"Erro imports/exports: {e}")
            return {'imports': [], 'exports': []}
    def _get_binary_info(self) -> Dict:
        try:
            return {
                'name': os.path.basename(self.binary_path),
                'path': self.binary_path,
                'size': self._execute_radare2_command('is'),
                'architecture': self._execute_radare2_command('iA'),
                'info': self._execute_radare2_command('i'),
            }
        except Exception as e:
            return {'error': str(e)}
    # ------------------------------------------------------------------
    # RESUME
    # ------------------------------------------------------------------
    def generate_resume_file(self, analysis_results: Dict, filename: str = "resume.txt") -> str:
        min_conf = self.resume_min_confidence
        max_findings = self.resume_max_findings
        max_code = self.resume_max_code_lines
        func_by_name = {f.name: f for f in analysis_results.get('functions', [])}
        all_findings = []
        for func in analysis_results.get('functions', []):
            for v in func.vulnerabilities:
                if v.confidence > min_conf:
                    all_findings.append(v)
        all_findings.sort(key=lambda v: (v.severity, v.confidence), reverse=True)
        top = all_findings[:max_findings]
        mitigations = analysis_results.get('mitigations') or self.mitigations or {}
        strings = analysis_results.get('interesting_strings', [])
        lines = []
        lines.append("=" * 80)
        lines.append("RESUME — PRINCIPAIS ACHADOS")
        lines.append("=" * 80)
        bin_info = analysis_results.get('binary_info', {})
        lines.append(f"Binário   : {bin_info.get('name', '?')}")
        lines.append(f"Caminho   : {bin_info.get('path', '?')}")
        lines.append(f"Timestamp : {analysis_results.get('timestamp', '?')}")
        lines.append(
            f"Mitigações: PIE={'yes' if mitigations.get('pie') else 'no'}  "
            f"NX={'yes' if mitigations.get('nx') else 'no'}  "
            f"Canary={'yes' if mitigations.get('canary') else 'no'}  "
            f"RELRO={mitigations.get('relro', 'unknown')}  "
            f"Fortify={'yes' if mitigations.get('fortify') else 'no'}")
        lines.append(f"Filtro    : confiança > {min_conf}")
        lines.append(f"Exibindo  : {len(top)} de {len(all_findings)} achados (por severidade)")
        stats = analysis_results.get('statistics', {})
        if stats.get('unreachable_findings'):
            lines.append(f"Aviso     : {stats['unreachable_findings']} achado(s) em funções não alcançáveis")
        lines.append("")
        threat = analysis_results.get('threat_analysis') or {}
        if threat:
            lines.append("=" * 80)
            lines.append("CLASSIFICAÇÃO DE AMEAÇA")
            lines.append("=" * 80)
            lines.append(f"Veredito : {threat.get('verdict', 'UNKNOWN')} "
                         f"(score {threat.get('score', 0):.1f}/100)")
            if threat.get('reasons'):
                lines.append("Motivos  :")
                for r in threat['reasons'][:10]:
                    lines.append(f"  - {r}")
            if threat.get('mitre_techniques'):
                lines.append(f"MITRE    : {', '.join(threat['mitre_techniques'])}")
            if threat.get('packer_name'):
                lines.append(f"Packer   : {threat['packer_name']}")
            if threat.get('crypto_detected'):
                lines.append("Crypto   : " + ", ".join(
                    c['algo'] for c in threat['crypto_detected']))
            iocs = threat.get('iocs', {}) or {}
            if iocs.get('urls'):
                lines.append(f"URLs     : {len(iocs['urls'])}")
                for u in iocs['urls'][:5]:
                    lines.append(f"  - {u['value']}")
            if iocs.get('ips'):
                lines.append(f"IPs      : {len(iocs['ips'])}")
                for u in iocs['ips'][:5]:
                    lines.append(f"  - {u['value']}")
            if iocs.get('domains'):
                lines.append(f"Domínios : {len(iocs['domains'])}")
                for u in iocs['domains'][:5]:
                    lines.append(f"  - {u['value']}")
            if iocs.get('mutexes'):
                lines.append(f"Mutexes  : {len(iocs['mutexes'])}")
                for u in iocs['mutexes'][:5]:
                    lines.append(f"  - {u['value']}")
            if threat.get('persistence_indicators'):
                lines.append("Persistência:")
                for p in threat['persistence_indicators'][:5]:
                    conf = p.get('confidence', '?')
                    lines.append(f"  - {p['indicator']} ({p['mitre']}, {conf})")
            if threat.get('anti_debug_indicators'):
                lines.append("Anti-debug/VM:")
                for a in threat['anti_debug_indicators'][:5]:
                    conf = a.get('confidence', '?')
                    lines.append(f"  - {a['indicator']} ({a['mitre']}, {conf})")
            if threat.get('injection_indicators'):
                lines.append("Injection:")
                for i in threat['injection_indicators'][:5]:
                    conf = i.get('confidence', '?')
                    lines.append(f"  - {i['api']} ({i['mitre']}, {conf})")
            if threat.get('overlay_size', 0) > 0:
                lines.append(f"Overlay  : {threat['overlay_size']} bytes")
            if threat.get('entrypoint_anomaly'):
                lines.append("Entry    : ANOMALIA DETECTADA")
            if threat.get('anomalous_sections'):
                lines.append(f"Seções   : {len(threat['anomalous_sections'])} anômalas")
            lines.append("")
        if strings:
            lines.append("=" * 80)
            lines.append("STRINGS INTERESSANTES (sinais, não vulnerabilidades)")
            lines.append("-" * 80)
            for s in strings[:15]:
                lines.append(f"  [{s['kind']:8s}] {s['vaddr']}  {s['description']}")
                lines.append(f"            texto: {s['string'][:100]}")
                if s['referenced_by']:
                    lines.append(f"            refs : {', '.join(s['referenced_by'])}")
            if len(strings) > 15:
                lines.append(f"  ... (+{len(strings) - 15} outras)")
            lines.append("")
        if top:
            lines.append("ÍNDICE:")
            for idx, v in enumerate(top, 1):
                fr = func_by_name.get(v.function_name)
                reach_mark = "" if (fr is None or fr.reachable) else " [UNREACHABLE]"
                lines.append(
                    f"  [{idx:02d}] SEV {v.severity:4.1f}  CONF {v.confidence:.2f}  "
                    f"{v.type.value}  —  {v.function_name}{reach_mark}")
            lines.append("")
            lines.append("=" * 80)
            lines.append("")
        shown_functions = set()
        for idx, v in enumerate(top, 1):
            func = func_by_name.get(v.function_name)
            lines.append(f"[{idx}] {v.type.value}")
            lines.append("-" * 80)
            lines.append(f"Função      : {v.function_name}")
            if func:
                lines.append(f"Endereço    : {func.address}")
                lines.append(f"Complexidade: {func.complexity}  |  Basic blocks: {func.basic_blocks}")
                lines.append(f"Decompilador: {func.decompiler_used}")
                lines.append(f"Alcançável  : {'sim' if func.reachable else 'NÃO'}")
            lines.append(f"Severidade  : {v.severity:.1f}/10")
            lines.append(f"Confiança   : {v.confidence:.2f}")
            lines.append(f"Linha       : {v.line_number}")
            lines.append(f"Trecho      : {v.line_content}")
            lines.append(f"Descrição   : {v.description}")
            lines.append(f"Remediação  : {v.remediation}")
            if v.taint_flow:
                lines.append(f"Fluxo       : {v.taint_flow}")
            if v.context_notes:
                lines.append(f"Contexto    : {'; '.join(v.context_notes)}")
            lines.append("")
            if func is None or func.name in shown_functions:
                if func is None:
                    lines.append("(sem pseudocódigo)")
                else:
                    lines.append(f"(pseudocódigo de '{func.name}' já exibido)")
                lines.append("")
                continue
            shown_functions.add(func.name)
            code = func.code_lines
            if not code:
                lines.append("(pseudocódigo vazio)")
                lines.append("")
                continue
            if len(code) > max_code:
                if v.line_number > 0:
                    center = v.line_number - 1
                    half = max_code // 2
                    start = max(0, center - half)
                    end = min(len(code), start + max_code)
                    lines.append(f"--- Pseudocódigo (linhas {start+1}-{end} de {len(code)}) ---")
                    window = list(enumerate(code[start:end], start=start + 1))
                else:
                    lines.append(f"--- Pseudocódigo (primeiras {max_code} de {len(code)}) ---")
                    window = list(enumerate(code[:max_code], start=1))
            else:
                lines.append(f"--- Pseudocódigo completo ({len(code)} linhas) ---")
                window = list(enumerate(code, start=1))
            for line_no, ln in window:
                marker = " >> " if line_no == v.line_number else "    "
                lines.append(f"{marker}{line_no:4d}: {ln}")
            lines.append("")
        lines.append("=" * 80)
        lines.append("FIM DO RESUME")
        lines.append("=" * 80)
        resume_path = self.output_dir / filename
        with open(resume_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines))
        logger.info(f"Resume salvo em: {resume_path}")
        return str(resume_path)
    def generate_detailed_report(self, analysis_results: Dict) -> str:
        r = []
        r.append("=" * 80)
        r.append("ANÁLISE REVERSE ENGINEERING DETALHADA")
        r.append("=" * 80)
        r.append("")
        bi = analysis_results.get('binary_info', {})
        r.append("INFORMAÇÕES DO BINÁRIO:")
        r.append(f"  Nome: {bi.get('name', '?')}")
        r.append(f"  Caminho: {bi.get('path', '?')}")
        r.append(f"  Arquitetura: {bi.get('architecture', '?')}")
        m = analysis_results.get('mitigations') or self.mitigations or {}
        r.append("  Mitigações:")
        r.append(f"    PIE={m.get('pie')}  NX={m.get('nx')}  Canary={m.get('canary')}  "
                 f"RELRO={m.get('relro')}  Fortify={m.get('fortify')}")
        threat = analysis_results.get('threat_analysis') or {}
        if threat:
            r.append("CLASSIFICAÇÃO DE AMEAÇA:")
            r.append(f"  Veredito: {threat.get('verdict', '?')} "
                     f"(score {threat.get('score', 0):.1f}/100)")
            r.append(f"  Packed: {threat.get('is_packed')} "
                     f"({threat.get('packer_name') or 'n/a'})")
            if threat.get('mitre_techniques'):
                r.append(f"  MITRE: {', '.join(threat['mitre_techniques'])}")
            if threat.get('crypto_detected'):
                r.append("  Crypto: " + ", ".join(
                    c['algo'] for c in threat['crypto_detected']))
            if threat.get('reasons'):
                r.append("  Motivos:")
                for rr in threat['reasons'][:15]:
                    r.append(f"    - {rr}")
            iocs = threat.get('iocs', {}) or {}
            total_iocs = sum(len(v) for k, v in iocs.items()
                             if isinstance(v, list) and k != 'hashes')
            if iocs.get('hashes'):
                total_iocs += sum(len(v) for v in iocs['hashes'].values())
            if total_iocs:
                r.append(f"  IOCs totais: {total_iocs}")
            r.append("")
        r.append("")
        st = analysis_results.get('statistics', {})
        r.append("ESTATÍSTICAS:")
        r.append(f"  Funções analisadas: {st.get('total_functions', 0)}")
        r.append(f"  Vulnerabilidades: {st.get('total_vulnerabilities', 0)}")
        r.append(f"  Em funções não alcançáveis: {st.get('unreachable_findings', 0)}")
        r.append(f"  Strings interessantes: {st.get('interesting_strings', 0)}")
        r.append(f"  Tempo: {st.get('analysis_time_seconds', 0):.2f}s")
        r.append("")
        funcs = analysis_results.get('functions', [])
        vuln_funcs = [f for f in funcs if f.vulnerabilities]
        if vuln_funcs:
            r.append("FUNÇÕES COM VULNERABILIDADES:")
            r.append("-" * 60)
            vuln_funcs.sort(key=lambda f: max((v.severity for v in f.vulnerabilities), default=0),
                            reverse=True)
            for i, f in enumerate(vuln_funcs, 1):
                r.append(f"{i}. {f.name} @ {f.address}  (CC={f.complexity}, BB={f.basic_blocks}, "
                         f"reachable={'yes' if f.reachable else 'NO'})")
                r.append(f"   Decompilador: {f.decompiler_used}")
                for j, v in enumerate(sorted(f.vulnerabilities, key=lambda v: v.severity, reverse=True), 1):
                    r.append(f"   {j}. [{v.severity:.1f}] {v.type.value} (conf {v.confidence:.2f})")
                    r.append(f"      Linha {v.line_number}: {v.line_content}")
                    if v.taint_flow:
                        r.append(f"      Fluxo: {v.taint_flow}")
                    if v.context_notes:
                        r.append(f"      Notas: {'; '.join(v.context_notes)}")
                r.append("")
        else:
            r.append("Nenhuma vulnerabilidade encontrada.")
            r.append("")
        strings = analysis_results.get('interesting_strings', [])
        if strings:
            r.append("STRINGS INTERESSANTES:")
            r.append("-" * 60)
            for s in strings[:30]:
                r.append(f"  [{s['kind']:8s}] {s['vaddr']}  {s['string'][:80]}")
                if s['referenced_by']:
                    r.append(f"            refs: {', '.join(s['referenced_by'])}")
            r.append("")
        r.append("=" * 80)
        r.append("FIM DO RELATÓRIO")
        r.append("=" * 80)
        return "\n".join(r)
    @staticmethod
    def _json_default(obj):
        if is_dataclass(obj) and not isinstance(obj, type):
            return asdict(obj)
        if isinstance(obj, Enum):
            return obj.value
        return str(obj)
    def save_analysis_results(self, analysis_results, format='json'):
        ts = time.strftime('%Y%m%d_%H%M%S')
        fn = f"analysis_{ts}"
        if format == 'json':
            fp = self.output_dir / f"{fn}.json"
            with open(fp, 'w', encoding='utf-8') as f:
                json.dump(analysis_results, f, ensure_ascii=False, indent=2,
                          default=self._json_default)
            return str(fp)
        else:
            fp = self.output_dir / f"{fn}.txt"
            with open(fp, 'w', encoding='utf-8') as f:
                f.write(self.generate_detailed_report(analysis_results))
            return str(fp)
def main():
    parser = argparse.ArgumentParser(
        description="Análise reversa de binários com Radare2.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Exemplos:\n"
            "  python rpda.py /usr/bin/ls\n"
            "  python rpda.py -L -V --llm-stream /usr/bin/ls\n"
            "  python rpda.py --gen-harnesses /usr/bin/ls\n"
            "  python rpda.py --gen-yara /usr/bin/ls\n"
            "  python rpda.py --compare analysis_output/analysis_OLD.json /usr/bin/ls\n"
        ),
    )
    parser.add_argument("binary_path")
    parser.add_argument("--output-dir", "-o", default="./analysis_output")
    parser.add_argument("--llm", "-L", "--L", action="store_true", dest="llm",
                        help="Verifica achados com LLM local (Colibri)")
    parser.add_argument("--llm-top", type=int, default=10)
    parser.add_argument("--llm-max-lines", type=int, default=300)
    parser.add_argument("--llm-model", default="qwen3-colibri")
    parser.add_argument("--llm-url", default="http://127.0.0.1:8000/v1")
    parser.add_argument("--llm-api-key", default="REDACTED")
    parser.add_argument("--llm-timeout", type=int, default=600)
    parser.add_argument("--llm-no-tools", action="store_true")
    parser.add_argument("--llm-tool-rounds", type=int, default=3)
    parser.add_argument("--llm-verbose", "-V", action="store_true")
    parser.add_argument("--llm-stream", action="store_true")
    parser.add_argument("--llm-audit", action="store_true",
                        help="Segunda passada: busca falsos negativos (audit)")
    parser.add_argument("--llm-audit-only", action="store_true",
                        help="Só faz audit (pula verificação)")
    parser.add_argument("--gen-harnesses", action="store_true",
                        help="Gera harness C para cada achado confirmado com entrada")
    parser.add_argument("--harness-min-conf", type=float, default=0.8)
    parser.add_argument("--compare", metavar="BASELINE_JSON",
                        help="Compara com análise anterior e gera delta")
    parser.add_argument("--no-threat", action="store_true",
                        help="Pula a classificação de ameaça (packing/crypto/IOC)")
    parser.add_argument("--gen-yara", action="store_true",
                        help="Gera regra YARA para o binário")
    parser.add_argument("--yara-name", default=None,
                        help="Nome customizado para a regra YARA")
    args = parser.parse_args()
    if not os.path.exists(args.binary_path):
        print(f"Erro: arquivo não encontrado: {args.binary_path}")
        sys.exit(1)
    try:
        analyzer = ReverseEngineerAnalyzer(args.binary_path, output_dir=args.output_dir)
        analyzer.enable_threat_classification = not args.no_threat
        print(f"Iniciando análise: {args.binary_path}")
        results = analyzer.run_full_analysis()
        if 'error' in results:
            print(f"Erro: {results['error']}")
            sys.exit(1)
        print("\n" + "=" * 80)
        print(analyzer.generate_detailed_report(results))
        jf = analyzer.save_analysis_results(results, 'json')
        tf = analyzer.save_analysis_results(results, 'txt')
        rf = analyzer.generate_resume_file(results)
        print(f"\nArquivos salvos:")
        print(f"  JSON  : {jf}")
        print(f"  TXT   : {tf}")
        print(f"  RESUME: {rf}")
        if args.gen_harnesses:
            print("\n" + "=" * 80)
            print("GERAÇÃO DE HARNESSES")
            print("=" * 80)
            harnesses = analyzer._generate_fuzz_harnesses(
                results, min_conf=args.harness_min_conf)
            if harnesses:
                for h in harnesses:
                    print(f"  {h}")
                print(f"\nTotal: {len(harnesses)} harness(es) em "
                      f"{analyzer.output_dir / 'harnesses'}/")
            else:
                print("  Nenhum harness gerado.")
        if args.compare:
            print("\n" + "=" * 80)
            print("DELTA ANALYSIS")
            print("=" * 80)
            delta = analyzer.compare_analyses(args.compare, results)
            s = delta['summary']
            print(f"Baseline : {s['baseline_total']}")
            print(f"Atual    : {s['current_total']}")
            print(f"Novos    : {s['new']}")
            print(f"Corrigidos: {s['fixed']}")
            print(f"Iguais   : {s['unchanged']}")
            if delta['new']:
                print("\nNOVOS ACHADOS:")
                for v in delta['new'][:20]:
                    print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
            if delta['fixed']:
                print("\nACHADOS CORRIGIDOS:")
                for v in delta['fixed'][:20]:
                    print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
            import time as _t
            delta_path = analyzer.output_dir / f"delta_{_t.strftime('%Y%m%d_%H%M%S')}.json"
            delta_path.write_text(
                json.dumps(delta, ensure_ascii=False, indent=2, default=str),
                encoding='utf-8')
            print(f"\nDelta salvo: {delta_path}")
        if args.llm:
            print("\n" + "=" * 80)
            print("VERIFICAÇÃO POR LLM")
            print("=" * 80)
            try:
                from llm_verify import LLMVerifier
            except ImportError:
                print("Erro: llm_verify.py não encontrado no diretório.")
                sys.exit(1)
            verifier = LLMVerifier(
                base_url=args.llm_url,
                api_key=args.llm_api_key,
                model=args.llm_model,
                timeout=args.llm_timeout,
                max_code_lines=args.llm_max_lines,
                top_n=args.llm_top,
                output_dir=str(analyzer.output_dir),
                analyzer=analyzer,
                use_tools=not args.llm_no_tools,
                max_tool_rounds=args.llm_tool_rounds,
                verbose=args.llm_verbose,
                stream=args.llm_stream,
                audit=args.llm_audit,
                audit_only=args.llm_audit_only,
            )
            verifier.run_from_dict(
                results,
                out_json="verified.json",
                out_txt="resume_verified.txt",
            )
            print(f"\nVerificação concluída:")
            print(f"  Vereditos: {analyzer.output_dir / 'verified.json'}")
            print(f"  Resumo   : {analyzer.output_dir / 'resume_verified.txt'}")
        if args.gen_yara:
            print("\n" + "=" * 80)
            print("GERAÇÃO DE REGRA YARA")
            print("=" * 80)
            yara_text = analyzer._generate_yara_rule(results, name=args.yara_name)
            safe = re.sub(r'[^A-Za-z0-9_]', '_',
                          (results.get('binary_info') or {}).get('name', 'unknown'))
            yara_path = analyzer.output_dir / f"{safe}.yar"
            yara_path.write_text(yara_text, encoding='utf-8')
            print(yara_text)
            print(f"Regra salva em: {yara_path}")
        print("\nAnálise concluída!")
    except Exception as e:
        print(f"Erro: {e}")
        logger.error(f"Erro: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
if __name__ == "__main__":
    main()

