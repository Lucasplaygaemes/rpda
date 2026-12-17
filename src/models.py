from dataclasses import asdict, dataclass, field, is_dataclass
from enum import Enum
from typing import Dict, List, Optional, Tuple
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
    suppressed_by: Optional[str] = None
    occurrences: int = 1
    dynamic_status: Optional[str] = None
    dynamic_evidence: List[str] = field(default_factory=list)
    triage: Optional[str] = None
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
    managed: bool = False
    managed_rva: Optional[str] = None
    metadata_token: Optional[str] = None
    is_entrypoint: bool = False
    analysis_error: Optional[str] = None
    # Onda 17 — Delivery 1 (Eixo F)
    origin: str = 'unknown'          # 'crt' | 'framework' | 'library' | 'app' | 'unknown'
    origin_confidence: float = 0.0   # 0.0-1.0
    origin_evidence: List[str] = field(default_factory=list)
    framework_name: Optional[str] = None
@dataclass
class PlaybookMatch:
    name: str
    category: str
    description: str
    confidence: float
    matched_signals: List[str] = field(default_factory=list)
    confidence_range: Optional[Tuple[float, float]] = None
    capped_reason: Optional[str] = None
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
    overlay_kind: str = "none"
    entrypoint_anomaly: bool = False
    persistence_indicators: List[Dict] = field(default_factory=list)
    anti_debug_indicators: List[Dict] = field(default_factory=list)
    injection_indicators: List[Dict] = field(default_factory=list)
    credential_access_indicators: List[Dict] = field(default_factory=list)
    mining_indicators: List[Dict] = field(default_factory=list)
    shellcode_indicators: List[Dict] = field(default_factory=list)
    playbook_matches: List[Dict] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    evidence_support: int = 0
    suspicious_strings: List[Dict] = field(default_factory=list)
    score_breakdown: Dict = field(default_factory=dict)
    authenticode: Optional[Dict] = None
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

