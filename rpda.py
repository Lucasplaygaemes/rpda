import subprocess
import json
import re
import os
import sys
import time
import shutil
import traceback
from typing import List, Dict, Tuple, Set, Optional, Any
from dataclasses import dataclass, field, asdict, is_dataclass
from enum import Enum
from collections import defaultdict, deque
import hashlib
import logging
from pathlib import Path
import zlib
import argparse
import math
try:
    import yaml as _yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('reverse_analysis.log', encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)
def _env_str(name: str, default: str = "") -> str:
    v = os.environ.get(name)
    return v if v else default
def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    if not v:
        return default
    try:
        return int(v)
    except ValueError:
        return default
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
    SHELLCODE = "Shellcode / GetPC Pattern"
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
class PlaybookMatch:
    name: str
    category: str
    description: str
    confidence: float
    matched_signals: List[str] = field(default_factory=list)
@dataclass
class DecryptedString:
    encrypted_addr: str
    encrypted_hex: str
    decrypted: str
    method: str
    decrypt_function: str
    confidence: float
@dataclass
class ThreatReport:
    verdict: str
    score: float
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
    shellcode_indicators: List[Dict] = field(default_factory=list)
    playbook_matches: List[Dict] = field(default_factory=list)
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
SHELLCODE_BYTE_PATTERNS = [
    ('e800000000',   'GetPC via call $+5'),
    ('d9ee',         'fnstenv GetPC (FPU)'),
    ('d9d9',         'fnstcw GetPC'),
    ('64a130000000', 'mov eax, fs:[0x30] (PEB access)'),
    ('cd80',         'int 0x80 (Linux syscall)'),
    ('cd2e',         'int 0x2e (Windows syscall)'),
    ('0f34',         'sysenter'),
    ('0f05',         'syscall'),
    ('6681caff0f',   'Egg hunter (access)'),
]
SHELLCODE_INSTR_PATTERNS = [
    (r'\bcall\s+\$\+5', 'GetPC via call'),
    (r'\bfnstenv\b',    'fnstenv GetPC'),
    (r'fs:\[0x30\]',    'PEB walk'),
    (r'\bint\s+0x2e\b', 'Win syscall'),
    (r'\bint\s+0x80\b', 'Linux syscall'),
    (r'\bsysenter\b',   'sysenter'),
    (r'\bsyscall\b',    'syscall'),
]
# ---------------------------------------------------------------------------
# Default playbooks — match behavior families from threat signals
# ---------------------------------------------------------------------------
DEFAULT_PLAYBOOKS: Dict = {
    'playbooks': [
        {
            'name': 'rat',
            'category': 'RAT',
            'description': 'Remote Access Trojan — C2 + persistence + injection',
            'requires_any': ['network', 'persistence'],
            'boosts': [
                {'category': 'injection', 'weight': 0.15},
                {'category': 'anti_debug', 'weight': 0.10},
                {'category': 'mutex', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
        {
            'name': 'ransomware',
            'category': 'Ransomware',
            'description': 'Ransomware — crypto + file operations + anti-recovery',
            'requires_any': ['crypto', 'file_io'],
            'boosts': [
                {'category': 'anti_debug', 'weight': 0.10},
                {'category': 'registry', 'weight': 0.05},
                {'category': 'persistence', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'dropper',
            'category': 'Dropper',
            'description': 'Dropper — packed/obfuscated binary that writes payloads',
            'requires_any': ['packing', 'overlay'],
            'boosts': [
                {'category': 'file_io', 'weight': 0.15},
                {'category': 'shellcode', 'weight': 0.15},
                {'category': 'crypto', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'loader',
            'category': 'Loader',
            'description': 'Loader — packed + shellcode, no persistence',
            'requires_any': ['packing', 'shellcode'],
            'boosts': [
                {'category': 'anomalous_sections', 'weight': 0.10},
                {'category': 'entrypoint_anomaly', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'stealer',
            'category': 'Stealer',
            'description': 'Infostealer — credential access + network exfiltration',
            'requires_any': ['network'],
            'boosts': [
                {'category': 'crypto', 'weight': 0.10},
                {'category': 'registry', 'weight': 0.05},
                {'category': 'file_io', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'coinminer',
            'category': 'Coinminer',
            'description': 'Coinminer — crypto mining + network + threading',
            'requires_any': ['crypto', 'network'],
            'boosts': [
                {'category': 'persistence', 'weight': 0.10},
            ],
            'min_signals': 2,
        },
        {
            'name': 'backdoor',
            'category': 'Backdoor',
            'description': 'Backdoor — network listener + persistence',
            'requires_any': ['network', 'persistence'],
            'boosts': [
                {'category': 'injection', 'weight': 0.10},
                {'category': 'mutex', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
        {
            'name': 'rootkit',
            'category': 'Rootkit',
            'description': 'Rootkit — injection + anti-debug + persistence',
            'requires_any': ['injection', 'anti_debug'],
            'boosts': [
                {'category': 'persistence', 'weight': 0.10},
                {'category': 'network', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
    ]
}
def _normalize_to_dict(obj):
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
    def __init__(self, binary_path: str, output_dir: str = "./analysis_output",
                 rules_dir: Optional[str] = None):
        self.binary_path = binary_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        if not self._check_radare2():
            raise Exception("Radare2 not found. Please install Radare2.")
        self.r2 = None
        self._connect_to_radare2()
        self.analysis_timeout = 60
        self.max_functions = 1000
        self.vulnerability_patterns = self._load_vulnerability_patterns()
        self.security_rules = self._load_security_rules()
        self.rules_loaded = 0
        self._playbooks: List[Dict] = list(DEFAULT_PLAYBOOKS.get('playbooks', []))
        if rules_dir:
            self._load_external_rules(rules_dir)
            self._load_external_playbooks(rules_dir)
        self._decompiler_chain = self._detect_available_decompilers()
        logger.info(f"Decompiler chain detected: {self._decompiler_chain}")
        self.mitigations = self._get_mitigations()
        logger.info(f"Mitigations detected: {self.mitigations}")
        self._layout_cache: Dict[str, Dict] = {}
        self._taint_map: Dict[str, Dict] = {}
        self._params_cache: Dict[str, List[str]] = {}
        self._decompiler_calls_cache: Dict[str, Dict[str, Set[str]]] = {}
        self._call_graph: Dict[str, Dict[str, Set[str]]] = {'forward': {}, 'reverse': {}}
        self._reachable: Set[str] = set()
        logger.info(f"Initializing analysis for: {binary_path}")
        self.resume_min_confidence = 0.70
        self.resume_max_findings = 30
        self.resume_max_code_lines = 300
        self.enable_threat_classification = True
        self.enable_playbooks = True
        self.enable_auto_decrypt = True
        self.auto_decrypt_max = 20
    # =================================================================
    # External rules and playbooks loading
    # =================================================================
    def _load_external_rules(self, rules_dir: str):
        rules_path = Path(rules_dir)
        if not rules_path.is_dir():
            logger.warning(f"Rules directory not found: {rules_dir}")
            return
        for pattern in ('*.yaml', '*.yml', '*.json'):
            for rule_file in sorted(rules_path.glob(pattern)):
                if rule_file.name in ('playbooks.yaml', 'playbooks.yml', 'playbooks.json'):
                    continue
                try:
                    if rule_file.suffix == '.json':
                        data = json.loads(rule_file.read_text(encoding='utf-8'))
                    else:
                        if not HAS_YAML:
                            logger.warning(
                                f"PyYAML not installed, skipping {rule_file.name}.")
                            continue
                        data = _yaml.safe_load(rule_file.read_text(encoding='utf-8'))
                    if not isinstance(data, dict):
                        continue
                    for rule in data.get('rules', []):
                        if not isinstance(rule, dict):
                            continue
                        if self._add_custom_rule(rule):
                            self.rules_loaded += 1
                except Exception as e:
                    logger.warning(f"Failed to load {rule_file.name}: {e}")
        if self.rules_loaded:
            logger.info(f"Loaded {self.rules_loaded} custom rules from {rules_dir}")
    def _load_external_playbooks(self, rules_dir: str):
        rules_path = Path(rules_dir)
        if not rules_path.is_dir():
            return
        for name in ('playbooks.yaml', 'playbooks.yml', 'playbooks.json'):
            pb_file = rules_path / name
            if not pb_file.exists():
                continue
            try:
                if pb_file.suffix == '.json':
                    data = json.loads(pb_file.read_text(encoding='utf-8'))
                else:
                    if not HAS_YAML:
                        logger.warning(
                            f"PyYAML not installed, skipping {pb_file.name}.")
                        continue
                    data = _yaml.safe_load(pb_file.read_text(encoding='utf-8'))
                playbooks = data.get('playbooks', []) if isinstance(data, dict) else []
                valid = [p for p in playbooks if isinstance(p, dict) and p.get('name')]
                if valid:
                    # User-defined playbooks augment defaults
                    self._playbooks.extend(valid)
                    logger.info(
                        f"Loaded {len(valid)} custom playbooks from {pb_file.name}")
            except Exception as e:
                logger.warning(f"Failed to load playbooks from {pb_file.name}: {e}")
    def _add_custom_rule(self, rule: Dict) -> bool:
        name = rule.get('name')
        pattern = rule.get('pattern', '')
        if not name or not pattern:
            return False
        try:
            re.compile(pattern)
        except re.error as e:
            logger.warning(f"Invalid regex in rule '{name}': {e}")
            return False
        type_name = rule.get('type', 'UNKNOWN')
        try:
            vtype = VulnerabilityType[type_name]
        except KeyError:
            vtype = VulnerabilityType.UNKNOWN
        self.vulnerability_patterns[name] = {
            'pattern': pattern,
            'type': vtype,
            'description': rule.get('description', f'Custom rule: {name}'),
            'remediation': rule.get('remediation', 'Review this code manually'),
        }
        return True
    # =================================================================
    # Shellcode detection
    # =================================================================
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
    def _scan_shellcode(self) -> List[Dict]:
        findings: List[Dict] = []
        seen_addrs: Set[int] = set()
        for hexpat, desc in SHELLCODE_BYTE_PATTERNS:
            addrs = self._search_hex_pattern(hexpat, max_hits=3)
            for addr in addrs:
                if addr in seen_addrs:
                    continue
                sec = self._get_section_for_addr(addr)
                if not sec or not sec['exec']:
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
    # =================================================================
    # ESIL emulation
    # =================================================================
    def _emulate_function(self, addr, register_setup=None, memory_setup=None,
                          max_steps=2000, dump_at=None) -> Dict:
        result = {
            'success': False, 'registers': {}, 'memory_dump': None,
            'steps': 0, 'error': None, 'addr': str(addr),
        }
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
                    hex_data = data_bytes.hex()
                    self._execute_radare2_command(f'wx {hex_data} @ {mem_addr}')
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
                target = result['registers'].get(dump_at) if dump_at in result['registers'] else dump_at
                if target:
                    try:
                        raw = self._execute_radare2_command(f'p8 64 @ {target}')
                        hexs = re.sub(r'[^0-9a-fA-F]', '', raw or '')
                        if len(hexs) % 2:
                            hexs = hexs[:-1]
                        result['memory_dump'] = hexs
                    except Exception:
                        pass
            result['success'] = True
        except Exception as e:
            result['error'] = str(e)
        return result
    # =================================================================
    # Auto-decrypt via ESIL + XOR heuristic
    # =================================================================
    def _detect_xor_decryptors(self) -> List[Dict]:
        """Find functions whose body contains a XOR-with-constant loop,
        characteristic of string decryption routines."""
        candidates = []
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
        if not re.search(r'[A-Za-z]{3,}', text):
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
    def _auto_decrypt_strings(self, max_results: int = 20) -> List[DecryptedString]:
        """Detect encrypted strings and try to recover plaintexts via
        XOR heuristic and ESIL emulation."""
        results: List[DecryptedString] = []
        seen_addrs: Set[Any] = set()
        decryptors = self._detect_xor_decryptors()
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
        if len(results) < max_results:
            for dec in decryptors[:3]:
                for enc in encrypted[:5]:
                    if enc['vaddr'] in seen_addrs:
                        continue
                    emu = self._emulate_function(
                        dec['addr'],
                        register_setup={'rdi': enc['addr']},
                        memory_setup={enc['addr']: enc['data']},
                        max_steps=500,
                        dump_at='rdi',
                    )
                    if not emu.get('success') or not emu.get('memory_dump'):
                        continue
                    try:
                        raw_bytes = bytes.fromhex(emu['memory_dump'])
                    except ValueError:
                        continue
                    text = raw_bytes.split(b'\x00', 1)[0].decode('utf-8', errors='ignore').strip()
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
    # =================================================================
    # Playbooks — behavioral family classification
    # =================================================================
    def _extract_signals_from_threat(self, threat: Dict) -> Set[str]:
        """Convert a threat report dict into a flat set of present signals."""
        signals: Set[str] = set()
        if threat.get('persistence_indicators'):
            signals.add('persistence')
        if threat.get('anti_debug_indicators'):
            signals.add('anti_debug')
        if threat.get('injection_indicators'):
            signals.add('injection')
        if threat.get('shellcode_indicators'):
            signals.add('shellcode')
        if threat.get('crypto_detected'):
            signals.add('crypto')
        if threat.get('is_packed'):
            signals.add('packing')
        if threat.get('overlay_size', 0) > 0:
            signals.add('overlay')
        if threat.get('anomalous_sections'):
            signals.add('anomalous_sections')
        if threat.get('entrypoint_anomaly'):
            signals.add('entrypoint_anomaly')
        iocs = threat.get('iocs', {}) or {}
        if iocs.get('urls') or iocs.get('ips') or iocs.get('domains'):
            signals.add('network')
        if iocs.get('registry_paths'):
            signals.add('registry')
        if iocs.get('file_paths'):
            signals.add('file_io')
        if iocs.get('mutexes'):
            signals.add('mutex')
        return signals
    def _match_playbooks(self, threat: Dict) -> List[PlaybookMatch]:
        """Match playbooks against threat signals, ranked by confidence."""
        signals = self._extract_signals_from_threat(threat)
        matches: List[PlaybookMatch] = []
        for pb in self._playbooks:
            required = pb.get('requires_any', []) or []
            matched_required = [r for r in required if r in signals]
            min_signals = int(pb.get('min_signals', 1))
            if len(matched_required) < min_signals:
                continue
            base = min(0.55 + 0.15 * len(matched_required), 0.85)
            boost_score = 0.0
            boost_names: List[str] = []
            for b in pb.get('boosts', []) or []:
                cat = b.get('category')
                if not cat:
                    continue
                if cat in signals:
                    weight = float(b.get('weight', 0.10))
                    boost_score += weight
                    boost_names.append(cat)
            confidence = round(min(base + boost_score, 0.95), 2)
            matches.append(PlaybookMatch(
                name=pb.get('name', '?'),
                category=pb.get('category', 'Unknown'),
                description=pb.get('description', ''),
                confidence=confidence,
                matched_signals=matched_required + boost_names,
            ))
        matches.sort(key=lambda m: m.confidence, reverse=True)
        return matches
    # =================================================================
    # Export Ghidra
    # =================================================================
    def _export_ghidra_script(self, analysis_results: Dict,
                              output_path: Optional[str] = None) -> str:
        if output_path is None:
            safe = re.sub(
                r'[^A-Za-z0-9_]', '_',
                (analysis_results.get('binary_info') or {}).get('name', 'binary'))
            output_path = self.output_dir / f"{safe}_ghidra.py"
        lines: List[str] = [
            "# Ghidra Python script — run via Script Manager",
            "# Generated by rpda",
            "",
            "from ghidra.program.model.listing import CodeUnit",
            "",
            "def add_bookmark(addr_str, category, comment):",
            "    try:",
            "        addr = toAddr(addr_str)",
            "        createBookmark(addr, category, comment[:1024])",
            "    except Exception as e:",
            "        print('bookmark failed', addr_str, e)",
            "",
            "def add_plate(addr_str, comment):",
            "    try:",
            "        addr = toAddr(addr_str)",
            "        cu = currentProgram.getListing().getCodeUnitAt(addr)",
            "        if cu:",
            "            cu.setComment(CodeUnit.PLATE_COMMENT, comment)",
            "    except Exception as e:",
            "        print('plate failed', addr_str, e)",
            "",
            "print('rpda: importing findings...')",
            "",
        ]
        threat = analysis_results.get('threat_analysis') or {}
        if threat:
            lines.append(
                f"# Verdict: {threat.get('verdict', '?')} "
                f"(score {threat.get('score', 0):.1f}/100)")
            if threat.get('mitre_techniques'):
                lines.append(f"# MITRE: {' '.join(threat['mitre_techniques'])}")
            for pb in threat.get('playbook_matches', []):
                lines.append(
                    f"# Playbook: {pb.get('category', '?')} "
                    f"({pb.get('confidence', 0):.2f})")
        count = 0
        for func in analysis_results.get('functions', []):
            if is_dataclass(func):
                func = asdict(func)
            faddr = func.get('address', '0x0')
            for v in func.get('vulnerabilities', []):
                if is_dataclass(v):
                    v = asdict(v)
                if v.get('confidence', 0) < 0.5:
                    continue
                vtype = v.get('type', 'Unknown')
                if isinstance(vtype, Enum):
                    vtype = vtype.value
                comment = (
                    f"[rpda] {vtype} "
                    f"(severity {v.get('severity', 0):.1f}/10, "
                    f"confidence {v.get('confidence', 0):.2f}): "
                    f"{v.get('description', '')}"
                )
                if v.get('taint_flow'):
                    comment += f" | flow: {v['taint_flow']}"
                if v.get('line_number', 0) > 0:
                    comment += f" (decompiled line {v['line_number']})"
                cat = "rpda_" + str(vtype).replace(' ', '_').replace('/', '_')
                safe_comment = comment.replace('"', "'").replace('\\', '/').replace('\n', ' ')
                lines.append(f'add_bookmark("{faddr}", "{cat}", "{safe_comment}")')
                count += 1
        lines.append("")
        lines.append(f"print(f'rpda: {count} bookmarks added')")
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        logger.info(f"Ghidra script saved to: {path}")
        return str(path)
    # =================================================================
    # Helpers
    # =================================================================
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
                self.r2 = r2pipe.open(self.binary_path, ['-e', 'bin.relocs.apply=true'])
                logger.info("Connected to Radare2 via r2pipe")
            except ImportError:
                logger.warning("r2pipe not installed; using internal r2mini")
                import r2mini
                self.r2 = r2mini.open(self.binary_path, ['-e', 'bin.relocs.apply=true'])
                logger.info("Connected via r2mini (fallback)")
        except Exception as e:
            logger.error(f"Failed to connect to Radare2: {e}")
            raise Exception("Failed to connect to Radare2")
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
                            description=f"double-free of '{var}' (first free on line {freed[var]})",
                            remediation="Null the pointer after free(); verify before freeing again",
                            context_notes=[f"first free on line {freed[var]}"],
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
                        description=f"possible use-after-free of '{var}' (freed on line {freed_line})",
                        remediation="Null the pointer after free() and never use it again",
                        context_notes=[f"freed on line {freed_line}"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulns.append(v)
                    reassigned.add(var)
        return vulns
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
// Findings : {vuln_types}
//
// Compile:
//   gcc -fsanitize=address,undefined -g -O1 -o {bin_name} {harness_name} <object>
// Fuzz:
//   mkdir in out; echo seed > in/a
//   afl-fuzz -i in -o out ./{bin_name} @@
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern {ret_type} {fname}({params_str});
int main(int argc, char **argv) {{
    if (argc < 2) {{
        fprintf(stderr, "Usage: %s <input_file>\\n", argv[0]);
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
                logger.warning(f"Failed to generate harness for {fname}: {e}")
        return generated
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
    def _load_vulnerability_patterns(self) -> Dict:
        return {
            'strcpy': {'pattern': r'\bstrcpy\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'strcpy can cause buffer overflow',
                       'remediation': 'Replace with strncpy or strlcpy'},
            'strcat': {'pattern': r'\bstrcat\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'strcat can cause buffer overflow',
                       'remediation': 'Replace with strlcat or snprintf'},
            'sprintf': {'pattern': r'\bsprintf\s*\(', 'type': VulnerabilityType.FORMAT_STRING,
                        'description': 'sprintf can cause format string vulnerability',
                        'remediation': 'Replace with snprintf'},
            'gets': {'pattern': r'\bgets\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                     'description': 'gets is dangerous',
                     'remediation': 'Replace with fgets'},
            'scanf': {'pattern': r'\bscanf\s*\([^)]*%s', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                      'description': 'scanf with %s',
                      'remediation': 'Replace with fscanf with size limit'},
            'memcpy': {'pattern': r'\bmemcpy\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                       'description': 'memcpy with potentially unvalidated size',
                       'remediation': 'Verify dest_size >= src_size before copying'},
            'alloca': {'pattern': r'\balloca\s*\(', 'type': VulnerabilityType.MEMORY_LEAK,
                       'description': 'alloca usage',
                       'remediation': 'Replace with malloc'},
            'vsnprintf': {'pattern': r'\bvsnprintf\s*\(', 'type': VulnerabilityType.FORMAT_STRING,
                          'description': 'vsnprintf may be misused',
                          'remediation': 'Verify return value'},
            'strncat': {'pattern': r'\bstrncat\s*\(', 'type': VulnerabilityType.BUFFER_OVERFLOW,
                        'description': 'strncat misused',
                        'remediation': 'Verify limits'},
            'printf_fmt': {'pattern': r'\bprintf\s*\(\s*[A-Za-z_]\w*\s*[,)]',
                           'type': VulnerabilityType.FORMAT_STRING,
                           'description': 'printf with non-literal format (format string)',
                           'remediation': 'Use printf("%s", var) instead of printf(var)'},
            'fprintf_fmt': {'pattern': r'\bfprintf\s*\(\s*[^,]+,\s*[A-Za-z_]\w*\s*[,)]',
                            'type': VulnerabilityType.FORMAT_STRING,
                            'description': 'fprintf with non-literal format',
                            'remediation': 'Use fprintf(stream, "%s", var)'},
            'popen_cmd': {'pattern': r'\bpopen\s*\(', 'type': VulnerabilityType.COMMAND_INJECTION,
                          'description': 'popen with potentially controlled command',
                          'remediation': 'Use execve with separate argv'},
            'malloc': {'pattern': r'\bmalloc\s*\([^)]*[^0-9]([0-9]+)[^0-9]*\)',
                       'type': VulnerabilityType.INTEGER_OVERFLOW,
                       'description': 'Potential integer overflow in malloc',
                       'remediation': 'Verify size'},
            'open': {'pattern': r'\bopen\s*\([^)]*[^a-zA-Z0-9_][^)]*\)',
                     'type': VulnerabilityType.PATH_TRAVERSAL,
                     'description': 'Potential path traversal',
                     'remediation': 'Validate paths'},
            'system': {'pattern': r'\bsystem\s*\(', 'type': VulnerabilityType.COMMAND_INJECTION,
                       'description': 'system can cause command injection',
                       'remediation': 'Use execve'},
            'sqlite3_exec': {'pattern': r'\bsqlite3_exec\s*\(', 'type': VulnerabilityType.SQL_INJECTION,
                             'description': 'Potential SQL injection',
                             'remediation': 'Use prepared statements'},
            'password': {'pattern': r'password\s*=\s*["\'][^"\']*["\']',
                         'type': VulnerabilityType.HARD_CREDENTIALS,
                         'description': 'Hardcoded credential',
                         'remediation': 'Use environment variables'},
            'passwd': {'pattern': r'passwd\s*=\s*["\'][^"\']*["\']',
                       'type': VulnerabilityType.HARD_CREDENTIALS,
                       'description': 'Hardcoded credential',
                       'remediation': 'Use environment variables'},
            'admin': {'pattern': r'admin\s*=\s*["\'][^"\']*["\']',
                      'type': VulnerabilityType.HARD_CREDENTIALS,
                      'description': 'Hardcoded credential',
                      'remediation': 'Use environment variables'},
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
            logger.error(f"Error in r2 command '{command}': {e}")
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
            logger.error(f"Error decompiling {addr}: {e}")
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
            logger.error(f"Error getting functions: {e}")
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
                    frm_s = self._normalize_addr(frm)
                    to_s = self._normalize_addr(to)
                    if not frm_s or not to_s:
                        continue
                    graph['forward'][frm_s].add(to_s)
                    graph['reverse'][to_s].add(frm_s)
        except Exception as e:
            logger.warning(f"agCj failed ({e}); empty call graph")
        return {'forward': dict(graph['forward']),
                'reverse': dict(graph['reverse'])}
    def _compute_reachability(self, functions: List[Dict]) -> Set[str]:
        entries = set()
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
        try:
            raw = self._execute_radare2_command('iAj')
            if raw:
                info = json.loads(raw)
                bin_info = info.get('bin', {}) if isinstance(info, dict) else {}
                entry = bin_info.get('entry') or bin_info.get('baddr')
                norm = self._normalize_addr(entry)
                if norm:
                    entries.add(norm)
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
        edges_count = sum(len(v) for v in self._call_graph['forward'].values())
        n_funcs = len([f for f in functions if f.get('addr')])
        if not entries:
            logger.warning("No entry point recognized; assuming all reachable")
            return {self._normalize_addr(f.get('addr')) for f in functions
                    if f.get('addr')}
        if edges_count == 0 and n_funcs > 5:
            logger.warning(
                f"Empty call graph ({n_funcs} functions, 0 edges); "
                f"assuming all reachable")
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
        if n_funcs > 0 and len(reachable) < n_funcs * 0.2:
            logger.warning(
                f"Low coverage: {len(reachable)}/{n_funcs} "
                f"({len(reachable)*100//max(n_funcs,1)}%). "
                f"entries={len(entries)}, edges={edges_count}")
        logger.info(
            f"Reachability: entries={len(entries)}, "
            f"reachable={len(reachable)}/{n_funcs}, "
            f"edges={edges_count}")
        return reachable
    # =================================================================
    # Taint analysis (intraprocedural)
    # =================================================================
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
                        sources[lhs] = f"source '{src}' (line {i+1})"
                    for var_m in re.finditer(r'\b([A-Za-z_]\w*)\b', line):
                        var = var_m.group(1)
                        if var not in ('if', 'else', 'while', 'for', 'return',
                                       'int', 'char', 'void', 'const', 'unsigned',
                                       'signed', 'long', 'short', 'float', 'double'):
                            if var not in tainted_vars:
                                tainted_vars.add(var)
                                sources[var] = f"source '{src}' (line {i+1})"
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
            notes.append(f"taint: tainted arg sanitized before '{sink_name}'")
            flow_parts = []
            for arg in tainted_args:
                for var in tainted_vars:
                    if re.search(r'\b' + re.escape(var) + r'\b', arg):
                        flow_parts.append(f"{sources.get(var, '?')} -> {var} -> {sink_name} (sanitized)")
                        break
            return new_conf, ("; ".join(flow_parts) if flow_parts else None)
        new_conf = min(1.0, base_confidence + 0.15)
        notes.append(f"taint: external input reaches '{sink_name}' without sanitization")
        flow_parts = []
        for arg in tainted_args:
            for var in tainted_vars:
                if re.search(r'\b' + re.escape(var) + r'\b', arg):
                    flow_parts.append(f"{sources.get(var, '?')} -> {var} -> {sink_name} (NOT sanitized)")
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
                                notes.append(f"data flow: {flow}")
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
                            line_number=0, line_content=f"(via AST) call: {call_name}",
                            confidence=0.85,
                            description=f"{pinfo['description']} (via AST)",
                            remediation=pinfo['remediation'],
                            context_notes=["call extracted from AST"],
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulnerabilities.append(v)
                        matched = True
                        break
                if not matched and call_name in self.security_rules['dangerous_calls']:
                    v = Vulnerability(
                        type=VulnerabilityType.CODE_EXECUTION,
                        function_name=function_name, line_number=0,
                        line_content=f"(via AST) dangerous call: {call_name}",
                        confidence=0.7,
                        description=f"Dangerous call to {call_name} (via AST)",
                        remediation=f"Review usage of {call_name}",
                        context_notes=["dangerous call extracted from AST"],
                    )
                    v.severity = self._compute_severity(v.type, v.confidence, None)
                    vulnerabilities.append(v)
        self._check_complexity_and_security_issues(
            function_name, code_lines, vulnerabilities, taint_info, layout)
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
                    description=f"Dangerous function usage: {call}",
                    remediation=f"Avoid direct use of {call}",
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
                            description=f"Memory allocation usage: {pattern}",
                            remediation="Verify memory is properly freed",
                        )
                        v.severity = self._compute_severity(v.type, v.confidence, None)
                        vulnerabilities.append(v)
    def _analyze_function(self, func_info) -> FunctionAnalysis:
        try:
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
                    for v in fa.vulnerabilities:
                        if param and re.search(r'\b' + re.escape(param) + r'\b', v.line_content):
                            if not v.taint_flow:
                                v.taint_flow = (
                                    f"[interproc] {info['from']}(line {info['line']}) "
                                    f"passes '{info['arg']}' -> param '{param}' -> {v.function_name}"
                                )
                                v.confidence = round(min(1.0, v.confidence + 0.15), 2)
                                v.severity = round(min(10.0, v.severity + 1.0), 1)
                                v.context_notes.append(
                                    f"interprocedural taint: param '{param}' receives tainted "
                                    f"input from '{info['from']}'"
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
            'shell': (r'(/bin/(sh|bash|dash)|bash -c|sh -c)', 'Shell reference'),
            'sqlish': (r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\s+', 'SQL string'),
            'creds': (r'(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]', 'Possible credential'),
            'format': (r'%[0-9]*[nsx]', 'Dangerous format specifier'),
            'paths': (r'(/etc/(passwd|shadow)|/tmp/|\.\./)', 'Sensitive path'),
            'debug': (r'(?i)(debug|internal error|assert)', 'Debug marker'),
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
            if ent is not None and ent > 7.2 and name.lower() not in ('.rodata', '.rdata', '.data'):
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
            text = s.get('string', '')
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
    def _check_api_referenced_by(self, api_name: str) -> Dict:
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
                                fcn_hex = self._normalize_addr(fcn)
                                if not fcn_hex:
                                    continue
                                info = {'addr': fcn_hex, 'name': fcn_name}
                                result['called_in'].append(info)
                                if fcn_hex in self._reachable:
                                    result['reachable_calls'].append(info)
        except Exception:
            pass
        return result
    def _find_string_matches(self, strings_data: List[Dict],
                             pattern: str) -> List[Dict]:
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
        imports_str = ' '.join(imports_raw).lower() if imports_raw else ''
        try:
            raw = self._execute_radare2_command('izzj')
            strings_data = json.loads(raw) if raw else []
        except Exception:
            strings_data = []
        persistence, anti_debug, injection = [], [], []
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
            reasons.append("entry point in anomalous section")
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
                f"(high: {sum(1 for p in persistence if p['confidence']=='high')})")
            for p in persistence:
                mitre.add(p['mitre'])
        if anti_debug:
            score += min(30, _weight(anti_debug))
            reasons.append(
                f"anti-debug/VM: {len(anti_debug)} "
                f"(high: {sum(1 for a in anti_debug if a['confidence']=='high')})")
            for a in anti_debug:
                mitre.add(a['mitre'])
        if injection:
            score += min(35, _weight(injection))
            reasons.append(
                f"injection: {', '.join(i['api'] for i in injection)} "
                f"(high: {sum(1 for i in injection if i['confidence']=='high')})")
            for i in injection:
                mitre.add(i['mitre'])
        if shellcode:
            high_sc = sum(1 for s in shellcode if s.get('confidence') == 'high')
            score += min(40, len(shellcode) * 8 + high_sc * 5)
            reasons.append(
                f"shellcode patterns: {len(shellcode)} "
                f"(high: {high_sc})")
            for s in shellcode:
                mitre.add(s.get('mitre', 'T1027'))
        if any(x in imports_str for x in ('createfile', 'writefile', 'fopen', 'fwrite')):
            score += 3
        if any(x in imports_str for x in ('socket', 'connect', 'send', 'recv',
                                          'winhttp', 'wininet', 'internetopen')):
            score += 5
            if n_urls + n_ips + n_domains > 0:
                score += 5
        if crypto and (n_urls > 0 or n_ips > 0):
            score += 15
            reasons.append("crypto + network: possible C2")
        if overlay > 0:
            score += 10 if overlay > 1024 else 0
            reasons.append(f"overlay: {overlay} bytes")
        if anomalies:
            score += min(15, len(anomalies) * 5)
            reasons.append(f"anomalous sections: {len(anomalies)}")
        m = self.mitigations or {}
        if not m.get('pie') and not m.get('canary') and not m.get('nx'):
            score += 5
            reasons.append("no modern mitigations")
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
                and not (persistence or injection or anti_debug or shellcode)):
            verdict = 'PACKED_PROGRAM'
        report = ThreatReport(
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
            shellcode_indicators=shellcode,
            playbook_matches=[],
            mitre_techniques=sorted(mitre),
            notes=[],
        )
        # Playbook matching (behavioral families)
        if getattr(self, 'enable_playbooks', True):
            try:
                threat_dict = asdict(report)
                matches = self._match_playbooks(threat_dict)
                report.playbook_matches = [asdict(m) for m in matches]
                if matches:
                    top = matches[0]
                    logger.info(
                        f"Playbook match: {top.category} "
                        f"({top.confidence:.2f}) — signals: {', '.join(top.matched_signals[:4])}")
            except Exception as e:
                logger.warning(f"Playbook matching failed: {e}")
        return report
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
        if threat.get('playbook_matches'):
            top = threat['playbook_matches'][0]
            meta_lines.append(
                f'        family = "{top.get("category", "unknown")}"')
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
        for sc in (threat.get('shellcode_indicators') or [])[:4]:
            hexstr = sc.get('hex') or ''
            if hexstr and len(hexstr) >= 4:
                strings_block.append(
                    f'        $shellcode_{idx} = {{ {hexstr} }}')
                idx += 1
        # Decrypted strings are strong IOCs
        for ds in (analysis_results.get('decrypted_strings') or [])[:5]:
            plain = ds.get('decrypted', '') or ''
            if len(plain) >= 8 and len(plain) <= 200:
                safe_v = plain.replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')
                strings_block.append(
                    f'        $decrypted_{idx} = "{safe_v}" ascii wide')
                idx += 1
                if '$decrypted_*' not in strong_groups:
                    strong_groups.append('$decrypted_*')
        if idx == 0:
            header = [
                f'rule {name}',
                '{',
            ] + meta_lines + [
                '',
                '    // No sufficiently unique IOC strings found.',
                '    // Suggestion: add hex patterns extracted from .text',
                '    // via `r2 -c "/x ..."` manually.',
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
    # =================================================================
    # Full analysis pipeline
    # =================================================================
    def run_full_analysis(self) -> Dict:
        logger.info("Starting full analysis...")
        start_time = time.time()
        try:
            binary_info = self._get_binary_info()
            functions = self._get_functions()
            if not functions:
                logger.warning("No functions found")
                return {'error': 'No functions found'}
            self._call_graph = self._build_call_graph()
            n_edges = sum(len(v) for v in self._call_graph['forward'].values())
            logger.info(f"Call graph: {n_edges} edges")
            self._reachable = self._compute_reachability(functions)
            logger.info(f"Reachable functions: {len(self._reachable)}")
            functions = functions[:self.max_functions]
            logger.info(f"Analyzing {len(functions)} functions...")
            analyzed_functions = []
            for i, func in enumerate(functions):
                try:
                    if i % 10 == 0:
                        logger.info(f"[pass1] {i+1}/{len(functions)}: {func.get('name', '?')}")
                    analyzed_functions.append(self._analyze_function(func))
                except Exception as e:
                    logger.error(f"Error analyzing {i}: {e}")
                    continue
            logger.info("[pass2] propagating interprocedural taint (1 level)...")
            inter_taint = self._propagate_taint_interprocedural(analyzed_functions)
            logger.info(f"[pass2] {len(inter_taint)} functions with tainted params")
            logger.info("[pass3] re-scoring (cross-decompiler + reachability)...")
            self._rescore_with_context(analyzed_functions, inter_taint)
            logger.info("Scanning interesting strings...")
            interesting_strings = self._scan_interesting_strings()
            logger.info(f"Interesting strings: {len(interesting_strings)}")
            # Auto-decrypt strings
            decrypted_strings: List[Dict] = []
            if getattr(self, 'enable_auto_decrypt', True):
                logger.info("Attempting auto-decrypt of encrypted strings...")
                try:
                    ds_list = self._auto_decrypt_strings(
                        max_results=self.auto_decrypt_max)
                    decrypted_strings = [asdict(d) for d in ds_list]
                    logger.info(f"Decrypted strings: {len(decrypted_strings)}")
                except Exception as e:
                    logger.warning(f"Auto-decrypt failed: {e}")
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
                'decrypted_strings': decrypted_strings,
                'statistics': {
                    'total_functions': total_funcs,
                    'total_vulnerabilities': total_vulns,
                    'complex_functions': len(complex_funcs),
                    'vulnerable_functions': len(vuln_funcs),
                    'unreachable_findings': unreachable_vulns,
                    'interesting_strings': len(interesting_strings),
                    'decrypted_strings': len(decrypted_strings),
                    'analysis_time_seconds': time.time() - start_time,
                },
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
            }
            logger.info(
                f"Done in {analysis_results['statistics']['analysis_time_seconds']:.2f}s")
            logger.info(f"Functions: {total_funcs} | Vulnerabilities: {total_vulns}")
            logger.info(f"Complex functions: {len(complex_funcs)} | Vulnerable: {len(vuln_funcs)}")
            if unreachable_vulns:
                logger.info(f"Findings in unreachable functions: {unreachable_vulns}")
            if getattr(self, 'enable_threat_classification', True):
                logger.info("Classifying threat (packing/crypto/IOC/shellcode/playbooks)...")
                try:
                    threat = self._classify_threat(analysis_results)
                    analysis_results['threat_analysis'] = asdict(threat)
                    logger.info(
                        f"Verdict: {threat.verdict} "
                        f"(score {threat.score:.1f}/100) — "
                        f"{'; '.join(threat.reasons[:3]) if threat.reasons else 'no signals'}"
                    )
                    if threat.playbook_matches:
                        top_pb = threat.playbook_matches[0]
                        logger.info(
                            f"Likely family: {top_pb.get('category', '?')} "
                            f"({top_pb.get('confidence', 0):.2f})")
                except Exception as e:
                    logger.warning(f"Threat classification failed: {e}")
                    analysis_results['threat_analysis'] = None
            return analysis_results
        except Exception as e:
            logger.error(f"Analysis error: {e}")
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
            logger.error(f"Imports/exports error: {e}")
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
    # =================================================================
    # Resume (top findings) file
    # =================================================================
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
        decrypted = analysis_results.get('decrypted_strings', [])
        lines = []
        lines.append("=" * 80)
        lines.append("RESUME — TOP FINDINGS")
        lines.append("=" * 80)
        bin_info = analysis_results.get('binary_info', {})
        lines.append(f"Binary    : {bin_info.get('name', '?')}")
        lines.append(f"Path      : {bin_info.get('path', '?')}")
        lines.append(f"Timestamp : {analysis_results.get('timestamp', '?')}")
        lines.append(
            f"Mitigations: PIE={'yes' if mitigations.get('pie') else 'no'}  "
            f"NX={'yes' if mitigations.get('nx') else 'no'}  "
            f"Canary={'yes' if mitigations.get('canary') else 'no'}  "
            f"RELRO={mitigations.get('relro', 'unknown')}  "
            f"Fortify={'yes' if mitigations.get('fortify') else 'no'}")
        lines.append(f"Filter     : confidence > {min_conf}")
        lines.append(f"Showing    : {len(top)} of {len(all_findings)} qualifying findings (by severity)")
        stats = analysis_results.get('statistics', {})
        if stats.get('unreachable_findings'):
            lines.append(f"Warning    : {stats['unreachable_findings']} finding(s) in unreachable functions")
        lines.append("")
        threat = analysis_results.get('threat_analysis') or {}
        if threat:
            lines.append("=" * 80)
            lines.append("THREAT CLASSIFICATION")
            lines.append("=" * 80)
            lines.append(f"Verdict  : {threat.get('verdict', 'UNKNOWN')} "
                         f"(score {threat.get('score', 0):.1f}/100)")
            if threat.get('reasons'):
                lines.append("Reasons  :")
                for r in threat['reasons'][:10]:
                    lines.append(f"  - {r}")
            if threat.get('mitre_techniques'):
                lines.append(f"MITRE    : {', '.join(threat['mitre_techniques'])}")
            if threat.get('packer_name'):
                lines.append(f"Packer   : {threat['packer_name']}")
            if threat.get('crypto_detected'):
                lines.append("Crypto   : " + ", ".join(
                    c['algo'] for c in threat['crypto_detected']))
            # Playbook matches (families)
            if threat.get('playbook_matches'):
                lines.append("Likely family:")
                for pb in threat['playbook_matches'][:3]:
                    lines.append(
                        f"  - {pb.get('category', '?')} "
                        f"(confidence {pb.get('confidence', 0):.2f}) — "
                        f"{pb.get('description', '')}")
                    signals = pb.get('matched_signals', [])
                    if signals:
                        lines.append(f"      signals: {', '.join(signals)}")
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
                lines.append(f"Domains  : {len(iocs['domains'])}")
                for u in iocs['domains'][:5]:
                    lines.append(f"  - {u['value']}")
            if iocs.get('mutexes'):
                lines.append(f"Mutexes  : {len(iocs['mutexes'])}")
                for u in iocs['mutexes'][:5]:
                    lines.append(f"  - {u['value']}")
            if threat.get('persistence_indicators'):
                lines.append("Persistence:")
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
            if threat.get('shellcode_indicators'):
                lines.append("Shellcode:")
                for s in threat['shellcode_indicators'][:5]:
                    conf = s.get('confidence', '?')
                    lines.append(
                        f"  - {s.get('pattern', '?')} at {s.get('addr', '?')} "
                        f"({s.get('section', '?')}, entropy {s.get('entropy', 0)}, {conf})")
            if threat.get('overlay_size', 0) > 0:
                lines.append(f"Overlay  : {threat['overlay_size']} bytes")
            if threat.get('entrypoint_anomaly'):
                lines.append("Entry    : ANOMALY DETECTED")
            if threat.get('anomalous_sections'):
                lines.append(f"Sections : {len(threat['anomalous_sections'])} anomalous")
            lines.append("")
        # Decrypted strings section
        if decrypted:
            lines.append("=" * 80)
            lines.append("DECRYPTED STRINGS")
            lines.append("-" * 80)
            for ds in decrypted[:20]:
                lines.append(
                    f"  [{ds.get('method', '?')}] {ds.get('encrypted_addr', '?')} "
                    f"-> {ds.get('decrypted', '')!r}")
                lines.append(
                    f"      decrypt function: {ds.get('decrypt_function', '?')} "
                    f"(confidence {ds.get('confidence', 0):.2f})")
            if len(decrypted) > 20:
                lines.append(f"  ... (+{len(decrypted) - 20} more)")
            lines.append("")
        if strings:
            lines.append("=" * 80)
            lines.append("INTERESTING STRINGS (signals, not vulnerabilities)")
            lines.append("-" * 80)
            for s in strings[:15]:
                lines.append(f"  [{s['kind']:8s}] {s['vaddr']}  {s['description']}")
                lines.append(f"            text: {s['string'][:100]}")
                if s['referenced_by']:
                    lines.append(f"            refs: {', '.join(s['referenced_by'])}")
            if len(strings) > 15:
                lines.append(f"  ... (+{len(strings) - 15} more)")
            lines.append("")
        if top:
            lines.append("INDEX:")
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
            lines.append(f"Function     : {v.function_name}")
            if func:
                lines.append(f"Address      : {func.address}")
                lines.append(f"Complexity   : {func.complexity}  |  Basic blocks: {func.basic_blocks}")
                lines.append(f"Decompiler   : {func.decompiler_used}")
                lines.append(f"Reachable    : {'yes' if func.reachable else 'NO'}")
            lines.append(f"Severity     : {v.severity:.1f}/10")
            lines.append(f"Confidence   : {v.confidence:.2f}")
            lines.append(f"Line         : {v.line_number}")
            lines.append(f"Snippet      : {v.line_content}")
            lines.append(f"Description  : {v.description}")
            lines.append(f"Remediation  : {v.remediation}")
            if v.taint_flow:
                lines.append(f"Flow         : {v.taint_flow}")
            if v.context_notes:
                lines.append(f"Context      : {'; '.join(v.context_notes)}")
            lines.append("")
            if func is None or func.name in shown_functions:
                if func is None:
                    lines.append("(no pseudocode)")
                else:
                    lines.append(f"(pseudocode for '{func.name}' already shown above)")
                lines.append("")
                continue
            shown_functions.add(func.name)
            code = func.code_lines
            if not code:
                lines.append("(empty pseudocode)")
                lines.append("")
                continue
            if len(code) > max_code:
                if v.line_number > 0:
                    center = v.line_number - 1
                    half = max_code // 2
                    start = max(0, center - half)
                    end = min(len(code), start + max_code)
                    lines.append(f"--- Pseudocode (lines {start+1}-{end} of {len(code)}) ---")
                    window = list(enumerate(code[start:end], start=start + 1))
                else:
                    lines.append(f"--- Pseudocode (first {max_code} of {len(code)} lines) ---")
                    window = list(enumerate(code[:max_code], start=1))
            else:
                lines.append(f"--- Full pseudocode ({len(code)} lines) ---")
                window = list(enumerate(code, start=1))
            for line_no, ln in window:
                marker = " >> " if line_no == v.line_number else "    "
                lines.append(f"{marker}{line_no:4d}: {ln}")
            lines.append("")
        lines.append("=" * 80)
        lines.append("END OF RESUME")
        lines.append("=" * 80)
        resume_path = self.output_dir / filename
        with open(resume_path, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines))
        logger.info(f"Resume saved to: {resume_path}")
        return str(resume_path)
    def generate_detailed_report(self, analysis_results: Dict) -> str:
        r = []
        r.append("=" * 80)
        r.append("DETAILED REVERSE ENGINEERING ANALYSIS")
        r.append("=" * 80)
        r.append("")
        bi = analysis_results.get('binary_info', {})
        r.append("BINARY INFO:")
        r.append(f"  Name: {bi.get('name', '?')}")
        r.append(f"  Path: {bi.get('path', '?')}")
        r.append(f"  Architecture: {bi.get('architecture', '?')}")
        m = analysis_results.get('mitigations') or self.mitigations or {}
        r.append("  Mitigations:")
        r.append(f"    PIE={m.get('pie')}  NX={m.get('nx')}  Canary={m.get('canary')}  "
                 f"RELRO={m.get('relro')}  Fortify={m.get('fortify')}")
        threat = analysis_results.get('threat_analysis') or {}
        if threat:
            r.append("THREAT CLASSIFICATION:")
            r.append(f"  Verdict: {threat.get('verdict', '?')} "
                     f"(score {threat.get('score', 0):.1f}/100)")
            r.append(f"  Packed: {threat.get('is_packed')} "
                     f"({threat.get('packer_name') or 'n/a'})")
            if threat.get('mitre_techniques'):
                r.append(f"  MITRE: {', '.join(threat['mitre_techniques'])}")
            if threat.get('crypto_detected'):
                r.append("  Crypto: " + ", ".join(
                    c['algo'] for c in threat['crypto_detected']))
            if threat.get('reasons'):
                r.append("  Reasons:")
                for rr in threat['reasons'][:15]:
                    r.append(f"    - {rr}")
            if threat.get('playbook_matches'):
                r.append("  Likely families:")
                for pb in threat['playbook_matches'][:3]:
                    r.append(
                        f"    - {pb.get('category', '?')} "
                        f"({pb.get('confidence', 0):.2f}): "
                        f"{pb.get('description', '')}")
                    signals = pb.get('matched_signals', [])
                    if signals:
                        r.append(f"      signals: {', '.join(signals)}")
            iocs = threat.get('iocs', {}) or {}
            total_iocs = sum(len(v) for k, v in iocs.items()
                             if isinstance(v, list) and k != 'hashes')
            if iocs.get('hashes'):
                total_iocs += sum(len(v) for v in iocs['hashes'].values())
            if total_iocs:
                r.append(f"  Total IOCs: {total_iocs}")
            if threat.get('shellcode_indicators'):
                r.append(f"  Shellcode patterns: {len(threat['shellcode_indicators'])}")
            r.append("")
        st = analysis_results.get('statistics', {})
        r.append("STATISTICS:")
        r.append(f"  Functions analyzed: {st.get('total_functions', 0)}")
        r.append(f"  Vulnerabilities: {st.get('total_vulnerabilities', 0)}")
        r.append(f"  In unreachable functions: {st.get('unreachable_findings', 0)}")
        r.append(f"  Interesting strings: {st.get('interesting_strings', 0)}")
        r.append(f"  Decrypted strings: {st.get('decrypted_strings', 0)}")
        r.append(f"  Time: {st.get('analysis_time_seconds', 0):.2f}s")
        r.append("")
        decrypted = analysis_results.get('decrypted_strings', [])
        if decrypted:
            r.append("DECRYPTED STRINGS:")
            r.append("-" * 60)
            for ds in decrypted[:30]:
                r.append(
                    f"  [{ds.get('method', '?')}] {ds.get('encrypted_addr', '?')} "
                    f"-> {ds.get('decrypted', '')!r}")
                r.append(f"      via {ds.get('decrypt_function', '?')}")
            r.append("")
        funcs = analysis_results.get('functions', [])
        vuln_funcs = [f for f in funcs if f.vulnerabilities]
        if vuln_funcs:
            r.append("FUNCTIONS WITH VULNERABILITIES:")
            r.append("-" * 60)
            vuln_funcs.sort(key=lambda f: max((v.severity for v in f.vulnerabilities), default=0),
                            reverse=True)
            for i, f in enumerate(vuln_funcs, 1):
                r.append(f"{i}. {f.name} @ {f.address}  (CC={f.complexity}, BB={f.basic_blocks}, "
                         f"reachable={'yes' if f.reachable else 'NO'})")
                r.append(f"   Decompiler: {f.decompiler_used}")
                for j, v in enumerate(sorted(f.vulnerabilities, key=lambda v: v.severity, reverse=True), 1):
                    r.append(f"   {j}. [{v.severity:.1f}] {v.type.value} (conf {v.confidence:.2f})")
                    r.append(f"      Line {v.line_number}: {v.line_content}")
                    if v.taint_flow:
                        r.append(f"      Flow: {v.taint_flow}")
                    if v.context_notes:
                        r.append(f"      Notes: {'; '.join(v.context_notes)}")
                r.append("")
        else:
            r.append("No vulnerabilities found.")
            r.append("")
        strings = analysis_results.get('interesting_strings', [])
        if strings:
            r.append("INTERESTING STRINGS:")
            r.append("-" * 60)
            for s in strings[:30]:
                r.append(f"  [{s['kind']:8s}] {s['vaddr']}  {s['string'][:80]}")
                if s['referenced_by']:
                    r.append(f"            refs: {', '.join(s['referenced_by'])}")
            r.append("")
        r.append("=" * 80)
        r.append("END OF REPORT")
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
# =====================================================================
# Batch mode
# =====================================================================
def run_batch_mode(directory: str, output_dir: str,
                   rules_dir: Optional[str] = None,
                   max_workers: int = 1) -> Dict:
    samples_dir = Path(directory)
    if not samples_dir.is_dir():
        logger.error(f"Batch mode: not a directory: {directory}")
        return {'error': f'not a directory: {directory}'}
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    samples = [p for p in sorted(samples_dir.iterdir())
               if p.is_file() and not p.is_symlink()]
    if not samples:
        logger.warning(f"Batch mode: no files in {directory}")
        return {'error': 'no files'}
    logger.info(f"Batch mode: {len(samples)} sample(s) in {directory}")
    results: List[Dict] = []
    errors: List[Dict] = []
    for idx, sample in enumerate(samples, 1):
        logger.info(f"[batch {idx}/{len(samples)}] {sample.name}")
        sample_out = out_root / sample.name
        sample_out.mkdir(parents=True, exist_ok=True)
        try:
            analyzer = ReverseEngineerAnalyzer(
                str(sample), output_dir=str(sample_out), rules_dir=rules_dir)
            res = analyzer.run_full_analysis()
            if 'error' in res:
                errors.append({'sample': sample.name, 'error': res['error']})
                continue
            analyzer.save_analysis_results(res, 'json')
            analyzer.save_analysis_results(res, 'txt')
            analyzer.generate_resume_file(res)
            threat = res.get('threat_analysis') or {}
            iocs = threat.get('iocs', {}) or {}
            mitre = threat.get('mitre_techniques', []) or []
            top_pb = (threat.get('playbook_matches') or [{}])[0]
            results.append({
                'sample': sample.name,
                'path': str(sample),
                'verdict': threat.get('verdict', 'UNKNOWN'),
                'score': threat.get('score', 0.0),
                'is_packed': threat.get('is_packed', False),
                'packer': threat.get('packer_name'),
                'family': top_pb.get('category'),
                'family_conf': top_pb.get('confidence', 0.0),
                'mitre': mitre,
                'num_iocs': (
                    len(iocs.get('urls', [])) + len(iocs.get('ips', []))
                    + len(iocs.get('domains', [])) + len(iocs.get('mutexes', []))
                ),
                'decrypted': len(res.get('decrypted_strings', [])),
                'total_vulns': res.get('statistics', {}).get('total_vulnerabilities', 0),
                'vulnerable_functions': res.get('statistics', {}).get('vulnerable_functions', 0),
                'crypto': [c.get('algo') for c in (threat.get('crypto_detected') or [])],
                'shellcode': len(threat.get('shellcode_indicators') or []),
                'persistence': len(threat.get('persistence_indicators') or []),
                'anti_debug': len(threat.get('anti_debug_indicators') or []),
                'injection': len(threat.get('injection_indicators') or []),
            })
        except Exception as e:
            logger.error(f"Batch mode failed for {sample.name}: {e}")
            errors.append({'sample': sample.name, 'error': str(e)})
    # Family clustering by shared mutex
    family_groups: Dict[str, List[str]] = defaultdict(list)
    for r in results:
        sample_name = r['sample']
        try:
            sample_out = out_root / sample_name
            json_files = sorted(sample_out.glob('analysis_*.json'))
            if not json_files:
                continue
            data = json.loads(json_files[-1].read_text(encoding='utf-8'))
            threat = data.get('threat_analysis') or {}
            iocs = threat.get('iocs', {}) or {}
            for mx in iocs.get('mutexes', []):
                family_groups[mx['value']].append(sample_name)
        except Exception:
            continue
    families = [
        {'mutex': mx, 'samples': sorted(set(samples_list))}
        for mx, samples_list in family_groups.items()
        if len(set(samples_list)) >= 2
    ]
    summary = {
        'directory': str(samples_dir),
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'total_samples': len(samples),
        'analyzed': len(results),
        'errors': errors,
        'results': results,
        'families': families,
        'statistics': {
            'normal': sum(1 for r in results if r['verdict'] == 'NORMAL'),
            'suspicious': sum(1 for r in results if r['verdict'] == 'SUSPICIOUS'),
            'possibly_infected': sum(1 for r in results if r['verdict'] == 'POSSIBLY_INFECTED'),
            'likely_malware': sum(1 for r in results if r['verdict'] == 'LIKELY_MALWARE'),
            'packed': sum(1 for r in results if r['verdict'] == 'PACKED_PROGRAM'),
            'packed_total': sum(1 for r in results if r['is_packed']),
            'with_shellcode': sum(1 for r in results if r['shellcode'] > 0),
            'with_persistence': sum(1 for r in results if r['persistence'] > 0),
            'with_injection': sum(1 for r in results if r['injection'] > 0),
            'with_decrypted_strings': sum(1 for r in results if r['decrypted'] > 0),
        },
    }
    summary_json = out_root / "batch_summary.json"
    summary_json.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=str),
        encoding='utf-8')
    md_lines = []
    md_lines.append(f"# Batch Analysis — {samples_dir}")
    md_lines.append("")
    md_lines.append(f"**Timestamp**: {summary['timestamp']}")
    md_lines.append(f"**Samples analyzed**: {summary['analyzed']}/{summary['total_samples']}")
    md_lines.append("")
    st = summary['statistics']
    md_lines.append("## Verdict Distribution")
    md_lines.append("")
    md_lines.append(f"- NORMAL: {st['normal']}")
    md_lines.append(f"- SUSPICIOUS: {st['suspicious']}")
    md_lines.append(f"- POSSIBLY_INFECTED: {st['possibly_infected']}")
    md_lines.append(f"- LIKELY_MALWARE: {st['likely_malware']}")
    md_lines.append(f"- PACKED_PROGRAM: {st['packed']}")
    md_lines.append("")
    md_lines.append(f"- With shellcode: {st['with_shellcode']}")
    md_lines.append(f"- With persistence: {st['with_persistence']}")
    md_lines.append(f"- With injection: {st['with_injection']}")
    md_lines.append(f"- With decrypted strings: {st['with_decrypted_strings']}")
    md_lines.append("")
    md_lines.append("## Samples")
    md_lines.append("")
    md_lines.append("| Sample | Verdict | Score | Family | Packed | Crypto | IOCs | Decrypt | Shellcode | Persist | Inject | Vulns |")
    md_lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in sorted(results, key=lambda x: x['score'], reverse=True):
        family_str = f"{r['family']} ({r['family_conf']:.2f})" if r['family'] else "-"
        md_lines.append(
            f"| {r['sample']} | {r['verdict']} | {r['score']:.1f} | {family_str} | "
            f"{'yes' if r['is_packed'] else 'no'} | "
            f"{','.join(r['crypto']) or '-'} | {r['num_iocs']} | {r['decrypted']} | "
            f"{r['shellcode']} | {r['persistence']} | {r['injection']} | {r['total_vulns']} |")
    md_lines.append("")
    if families:
        md_lines.append("## Family Clusters (shared mutexes)")
        md_lines.append("")
        for fam in families:
            md_lines.append(f"- **{fam['mutex']}** — samples: {', '.join(fam['samples'])}")
        md_lines.append("")
    if errors:
        md_lines.append("## Errors")
        md_lines.append("")
        for e in errors:
            md_lines.append(f"- {e['sample']}: {e['error']}")
        md_lines.append("")
    summary_md = out_root / "batch_summary.md"
    summary_md.write_text("\n".join(md_lines), encoding='utf-8')
    logger.info(f"Batch summary saved: {summary_json}")
    logger.info(f"Batch summary saved: {summary_md}")
    return summary
# =====================================================================
# CLI
# =====================================================================
def main():
    parser = argparse.ArgumentParser(
        description="Reverse-engineering of binaries with Radare2.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python rpda.py /usr/bin/ls\n"
            "  python rpda.py -L -V --llm-stream /usr/bin/ls\n"
            "  python rpda.py --gen-harnesses /usr/bin/ls\n"
            "  python rpda.py --gen-yara /usr/bin/ls\n"
            "  python rpda.py --compare analysis_output/analysis_OLD.json /usr/bin/ls\n"
            "  python rpda.py --rules ./rules /usr/bin/ls\n"
            "  python rpda.py --ghidra /usr/bin/ls\n"
            "  python rpda.py --emulate 0x401234 --emulate-arg rdi=buf --emulate-dump rdi /usr/bin/ls\n"
            "  python rpda.py --batch ./samples -o ./batch_output\n"
            "\n"
            "Supported environment variables (LLM):\n"
            "  RPDA_LLM_URL      base URL    (default: http://127.0.0.1:8000/v1)\n"
            "  RPDA_LLM_API_KEY  API key     (default: empty = no Authorization)\n"
            "  RPDA_LLM_MODEL    model       (default: qwen3-colibri)\n"
            "  RPDA_LLM_TIMEOUT  timeout sec (default: 600)\n"
            "  RPDA_LLM_TOP      top-N       (default: 10)\n"
            "  RPDA_LLM_MAX_LINES line limit (default: 300)\n"
            "\n"
            "Flags --llm-* have precedence over environment variables.\n"
        ),
    )
    parser.add_argument("binary_path", nargs='?',
                        help="Path to binary (or directory in --batch mode)")
    parser.add_argument("--output-dir", "-o", default="./analysis_output")
    parser.add_argument("--rules", default=None,
                        help="Directory with custom rules and playbooks "
                             "(*.yaml, *.yml, *.json)")
    parser.add_argument("--llm", "-L", "--L", action="store_true", dest="llm",
                        help="Verify findings with local LLM (Colibri)")
    parser.add_argument("--llm-top", type=int,
                        default=_env_int("RPDA_LLM_TOP", 10),
                        help="Top-N findings (or RPDA_LLM_TOP)")
    parser.add_argument("--llm-max-lines", type=int,
                        default=_env_int("RPDA_LLM_MAX_LINES", 300),
                        help="Max pseudocode lines (or RPDA_LLM_MAX_LINES)")
    parser.add_argument("--llm-model",
                        default=_env_str("RPDA_LLM_MODEL", "qwen3-colibri"),
                        help="Model (or RPDA_LLM_MODEL)")
    parser.add_argument("--llm-url",
                        default=_env_str("RPDA_LLM_URL", "http://127.0.0.1:8000/v1"),
                        help="Base URL (or RPDA_LLM_URL)")
    parser.add_argument("--llm-api-key",
                        default=_env_str("RPDA_LLM_API_KEY", ""),
                        help="API key (or RPDA_LLM_API_KEY). Empty = no Authorization")
    parser.add_argument("--llm-timeout", type=int,
                        default=_env_int("RPDA_LLM_TIMEOUT", 600),
                        help="Timeout (sec) (or RPDA_LLM_TIMEOUT)")
    parser.add_argument("--llm-no-tools", action="store_true")
    parser.add_argument("--llm-tool-rounds", type=int, default=3)
    parser.add_argument("--llm-verbose", "-V", action="store_true")
    parser.add_argument("--llm-stream", action="store_true")
    parser.add_argument("--llm-audit", action="store_true",
                        help="Second pass: search for false negatives (audit)")
    parser.add_argument("--llm-audit-only", action="store_true",
                        help="Only audit (skip verification)")
    parser.add_argument("--gen-harnesses", action="store_true",
                        help="Generate C harness for each high-confidence finding")
    parser.add_argument("--harness-min-conf", type=float, default=0.8)
    parser.add_argument("--compare", metavar="BASELINE_JSON",
                        help="Compare with previous analysis and produce delta")
    parser.add_argument("--no-threat", action="store_true",
                        help="Skip threat classification (packing/crypto/IOC/shellcode)")
    parser.add_argument("--no-playbooks", action="store_true",
                        help="Skip playbook matching (behavioral family classification)")
    parser.add_argument("--no-decrypt", action="store_true",
                        help="Skip auto-decrypt of encrypted strings via ESIL")
    parser.add_argument("--decrypt-max", type=int, default=20,
                        help="Max decrypted strings to recover (default: 20)")
    parser.add_argument("--gen-yara", action="store_true",
                        help="Generate a YARA rule for this binary")
    parser.add_argument("--yara-name", default=None,
                        help="Custom name for the YARA rule")
    parser.add_argument("--ghidra", action="store_true",
                        help="Export bookmarks/comments as a Ghidra Python script")
    parser.add_argument("--emulate", metavar="ADDR", default=None,
                        help="Emulate the function at ADDR using ESIL")
    parser.add_argument("--emulate-arg", action="append", default=None,
                        metavar="REG=VAL",
                        help="Register setup for emulation (e.g. rdi=0x10000). Repeatable.")
    parser.add_argument("--emulate-mem", action="append", default=None,
                        metavar="ADDR=DATA",
                        help="Memory setup for emulation (e.g. 0x10000=AAAA). Repeatable.")
    parser.add_argument("--emulate-dump", default=None,
                        help="Register or address to dump 64 bytes after emulation")
    parser.add_argument("--emulate-steps", type=int, default=2000,
                        help="Max ESIL steps (default: 2000)")
    parser.add_argument("--batch", action="store_true",
                        help="Batch mode: analyze every file in binary_path directory")
    args = parser.parse_args()
    # Batch mode
    if args.batch:
        if not args.binary_path:
            print("Error: --batch requires a directory path as first argument")
            sys.exit(1)
        if not os.path.isdir(args.binary_path):
            print(f"Error: not a directory: {args.binary_path}")
            sys.exit(1)
        try:
            summary = run_batch_mode(
                args.binary_path, args.output_dir,
                rules_dir=args.rules)
            if 'error' in summary:
                print(f"Error: {summary['error']}")
                sys.exit(1)
            st = summary['statistics']
            print("\n" + "=" * 80)
            print("BATCH SUMMARY")
            print("=" * 80)
            print(f"Samples analyzed : {summary['analyzed']}/{summary['total_samples']}")
            print(f"NORMAL           : {st['normal']}")
            print(f"SUSPICIOUS       : {st['suspicious']}")
            print(f"POSSIBLY_INFECTED: {st['possibly_infected']}")
            print(f"LIKELY_MALWARE   : {st['likely_malware']}")
            print(f"PACKED_PROGRAM   : {st['packed']}")
            print(f"With shellcode   : {st['with_shellcode']}")
            print(f"With persistence : {st['with_persistence']}")
            print(f"With injection   : {st['with_injection']}")
            print(f"With decrypts    : {st['with_decrypted_strings']}")
            if summary.get('families'):
                print(f"\nFamily clusters : {len(summary['families'])}")
                for fam in summary['families']:
                    print(f"  - {fam['mutex']}: {', '.join(fam['samples'])}")
            print(f"\nSummary: {args.output_dir}/batch_summary.json")
            print(f"         {args.output_dir}/batch_summary.md")
            sys.exit(0)
        except Exception as e:
            print(f"Error in batch mode: {e}")
            logger.error(f"Batch mode error: {e}")
            traceback.print_exc()
            sys.exit(1)
    # Single-file mode
    if not args.binary_path:
        print("Usage: python rpda.py <binary_path> [options]")
        print("       python rpda.py --batch <directory> [options]")
        sys.exit(1)
    if not os.path.exists(args.binary_path):
        print(f"Error: file not found: {args.binary_path}")
        sys.exit(1)
    try:
        analyzer = ReverseEngineerAnalyzer(
            args.binary_path, output_dir=args.output_dir,
            rules_dir=args.rules)
        analyzer.enable_threat_classification = not args.no_threat
        analyzer.enable_playbooks = not args.no_playbooks
        analyzer.enable_auto_decrypt = not args.no_decrypt
        analyzer.auto_decrypt_max = args.decrypt_max
        if args.rules:
            logger.info(f"Custom rules loaded: {analyzer.rules_loaded}")
            logger.info(f"Playbooks available: {len(analyzer._playbooks)}")
        print(f"Starting analysis: {args.binary_path}")
        results = analyzer.run_full_analysis()
        if 'error' in results:
            print(f"Error: {results['error']}")
            sys.exit(1)
        print("\n" + "=" * 80)
        print(analyzer.generate_detailed_report(results))
        jf = analyzer.save_analysis_results(results, 'json')
        tf = analyzer.save_analysis_results(results, 'txt')
        rf = analyzer.generate_resume_file(results)
        print(f"\nFiles saved:")
        print(f"  JSON  : {jf}")
        print(f"  TXT   : {tf}")
        print(f"  RESUME: {rf}")
        if args.ghidra:
            print("\n" + "=" * 80)
            print("GHIDRA EXPORT")
            print("=" * 80)
            ghidra_path = analyzer._export_ghidra_script(results)
            print(f"Ghidra script: {ghidra_path}")
            print("Load in Ghidra via: Window > Script Manager > Run Script")
        if args.emulate:
            print("\n" + "=" * 80)
            print("ESIL EMULATION")
            print("=" * 80)
            reg_setup = {}
            if args.emulate_arg:
                for pair in args.emulate_arg:
                    if '=' in pair:
                        k, v = pair.split('=', 1)
                        reg_setup[k.strip()] = v.strip()
            mem_setup = {}
            if args.emulate_mem:
                for pair in args.emulate_mem:
                    if '=' in pair:
                        k, v = pair.split('=', 1)
                        mem_setup[k.strip()] = v.strip()
            emu = analyzer._emulate_function(
                args.emulate,
                register_setup=reg_setup or None,
                memory_setup=mem_setup or None,
                max_steps=args.emulate_steps,
                dump_at=args.emulate_dump,
            )
            if emu.get('success'):
                print(f"Emulation of {args.emulate}: OK")
                interesting = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi',
                               'rip', 'rsp', 'rbp', 'eax', 'ebx', 'ecx',
                               'edx', 'eip', 'esp', 'ebp')
                for reg in interesting:
                    if reg in emu['registers']:
                        print(f"  {reg} = {emu['registers'][reg]}")
                if emu.get('memory_dump'):
                    print(f"  memory[{args.emulate_dump}] = {emu['memory_dump']}")
            else:
                print(f"Emulation failed: {emu.get('error')}")
        if args.gen_harnesses:
            print("\n" + "=" * 80)
            print("FUZZ HARNESS GENERATION")
            print("=" * 80)
            harnesses = analyzer._generate_fuzz_harnesses(
                results, min_conf=args.harness_min_conf)
            if harnesses:
                for h in harnesses:
                    print(f"  {h}")
                print(f"\nTotal: {len(harnesses)} harness(es) in "
                      f"{analyzer.output_dir / 'harnesses'}/")
            else:
                print("  No harness generated.")
        if args.compare:
            print("\n" + "=" * 80)
            print("DELTA ANALYSIS")
            print("=" * 80)
            delta = analyzer.compare_analyses(args.compare, results)
            s = delta['summary']
            print(f"Baseline  : {s['baseline_total']}")
            print(f"Current   : {s['current_total']}")
            print(f"New       : {s['new']}")
            print(f"Fixed     : {s['fixed']}")
            print(f"Unchanged : {s['unchanged']}")
            if delta['new']:
                print("\nNEW FINDINGS:")
                for v in delta['new'][:20]:
                    print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
            if delta['fixed']:
                print("\nFIXED FINDINGS:")
                for v in delta['fixed'][:20]:
                    print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
            delta_path = analyzer.output_dir / f"delta_{time.strftime('%Y%m%d_%H%M%S')}.json"
            delta_path.write_text(
                json.dumps(delta, ensure_ascii=False, indent=2, default=str),
                encoding='utf-8')
            print(f"\nDelta saved: {delta_path}")
        if args.llm:
            print("\n" + "=" * 80)
            print("LLM VERIFICATION")
            print("=" * 80)
            try:
                from llm_verify import LLMVerifier
            except ImportError:
                print("Error: llm_verify.py not found in current directory.")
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
            print(f"\nVerification completed:")
            print(f"  Verdicts: {analyzer.output_dir / 'verified.json'}")
            print(f"  Summary : {analyzer.output_dir / 'resume_verified.txt'}")
        if args.gen_yara:
            print("\n" + "=" * 80)
            print("YARA RULE GENERATION")
            print("=" * 80)
            yara_text = analyzer._generate_yara_rule(results, name=args.yara_name)
            safe = re.sub(r'[^A-Za-z0-9_]', '_',
                          (results.get('binary_info') or {}).get('name', 'unknown'))
            yara_path = analyzer.output_dir / f"{safe}.yar"
            yara_path.write_text(yara_text, encoding='utf-8')
            print(yara_text)
            print(f"Rule saved: {yara_path}")
        print("\nAnalysis completed!")
    except Exception as e:
        print(f"Error: {e}")
        logger.error(f"Error: {e}")
        traceback.print_exc()
        sys.exit(1)
if __name__ == "__main__":
    main()

