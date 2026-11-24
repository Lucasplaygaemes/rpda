"""Attack chain narrative — MITRE ATT&CK kill-chain ordered story.
Transforms flat signals (IOCs, MITRE, artifacts, behavioral strings,
persistence, injection) into a phased narrative so the analyst can read
"what the binary does" in one glance, ordered by ATT&CK execution flow.
"""
from collections import defaultdict
from typing import Dict, List
try:
    from .constants import SOURCE_FILE_TLDS
except Exception:  # pragma: no cover - fallback quando usado isolado
    SOURCE_FILE_TLDS = frozenset({'cc', 'h', 'c', 'cpp', 'py', 'js', 'rs', 'go', 'md'})
# MITRE ATT&CK technique -> kill-chain phase
_TECHNIQUE_TO_PHASE = {
    # Execution
    'T1204': 'execution', 'T1204.001': 'execution', 'T1204.002': 'execution',
    'T1059': 'execution', 'T1059.001': 'execution', 'T1059.003': 'execution',
    'T1059.005': 'execution', 'T1059.006': 'execution',
    'T1106': 'execution',
    # Persistence
    'T1547': 'persistence', 'T1547.001': 'persistence', 'T1547.004': 'persistence',
    'T1547.014': 'persistence',
    'T1053': 'persistence', 'T1053.003': 'persistence', 'T1053.005': 'persistence',
    'T1543': 'persistence', 'T1543.002': 'persistence',
    'T1546': 'persistence', 'T1546.004': 'persistence',
    # Privilege Escalation
    'T1055': 'privilege-escalation', 'T1055.002': 'privilege-escalation',
    'T1055.003': 'privilege-escalation', 'T1055.004': 'privilege-escalation',
    'T1055.012': 'privilege-escalation',
    # Defense Evasion
    'T1027': 'defense-evasion',
    'T1622': 'defense-evasion',
    'T1497': 'defense-evasion', 'T1497.001': 'defense-evasion',
    'T1140': 'defense-evasion',
    'T1112': 'defense-evasion',
    # Credential Access
    'T1555': 'credential-access', 'T1555.003': 'credential-access',
    # Discovery
    'T1082': 'discovery', 'T1012': 'discovery', 'T1057': 'discovery',
    # Lateral Movement
    'T1210': 'lateral-movement',
    'T1021': 'lateral-movement', 'T1021.002': 'lateral-movement',
    # Collection
    'T1005': 'collection', 'T1114': 'collection',
    # C2
    'T1071': 'c2', 'T1071.001': 'c2',
    'T1573': 'c2', 'T1573.001': 'c2',
    'T1095': 'c2',
    # Exfiltration
    'T1041': 'exfiltration', 'T1048': 'exfiltration',
    # Impact
    'T1486': 'impact',
    'T1490': 'impact',
    'T1498': 'impact',
    'T1485': 'impact',
    'T1489': 'impact',
}
_PHASE_ORDER = [
    'initial-access', 'execution', 'persistence', 'privilege-escalation',
    'defense-evasion', 'credential-access', 'discovery', 'lateral-movement',
    'collection', 'c2', 'exfiltration', 'impact',
]
_PHASE_LABEL = {
    'initial-access': 'Initial Access',
    'execution': 'Execution',
    'persistence': 'Persistence',
    'privilege-escalation': 'Privilege Escalation',
    'defense-evasion': 'Defense Evasion',
    'credential-access': 'Credential Access',
    'discovery': 'Discovery',
    'lateral-movement': 'Lateral Movement',
    'collection': 'Collection',
    'c2': 'Command & Control',
    'exfiltration': 'Exfiltration',
    'impact': 'Impact',
}
def compute_attack_chain(analysis_results: Dict, analyzer) -> Dict:
    """Return ordered kill-chain narrative.
    Returns:
      {
        'phases': [{'phase': str, 'label': str, 'steps': [...]}, ...],
        'summary': str,      # 1-line flow (Execution -> C2 -> Impact)
        'coverage': int,     # number of phases observed
      }
    """
    threat = analysis_results.get('threat_analysis') or {}
    re_ctx = analysis_results.get('re_context') or {}
    phases: Dict[str, List[Dict]] = defaultdict(list)
    def add(phase: str, kind: str, detail: str, confidence: str = 'medium'):
        phases[phase].append({
            'kind': kind,
            'detail': detail,
            'confidence': confidence,
        })
    # ---- Entry / initial access ----
    entrypoints = re_ctx.get('entrypoints') or []
    clr_entry = next(
        (ep for ep in entrypoints if ep.get('kind') == 'clr_managed'), None)
    if clr_entry:
        add('execution', 'entry',
            f"CLR entry {clr_entry.get('name', '?')} @ {clr_entry.get('addr', '?')}",
            'high')
    else:
        for ep in entrypoints:
            if ep.get('kind') == 'pe_entry':
                add('execution',
                    'entry',
                    f"PE entry {ep.get('name', '?')} @ {ep.get('addr', '?')}",
                    'high')
                break
    # ---- Exports — dynamic invocation (Wannacry-style) ----
    # Exports de DLL/loader nao sao evidencia de ataque: no maximo 3, 'medium'.
    for exp in [ep for ep in entrypoints if ep.get('kind') == 'export'][:3]:
        add('execution',
            'export',
            f"Export {exp.get('name', '?')} @ {exp.get('addr', '?')} "
            f"(dynamically invoked by host)",
            'medium')
    # ---- MITRE techniques directly ----
    for ttp in (threat.get('mitre_techniques') or []):
        phase = _TECHNIQUE_TO_PHASE.get(ttp)
        if phase:
            add(phase, 'mitre', ttp, 'medium')
    # ---- Persistence indicators ----
    for p in (threat.get('persistence_indicators') or []):
        if p.get('confidence', 'low') == 'low':
            continue  # string sem xref: nao e narrativa de ataque
        add('persistence',
            'persistence',
            f"{p.get('indicator', '?')} "
            f"[{p.get('mitre', '?')}, {p.get('confidence', '?')}]",
            p.get('confidence', 'medium'))
    # ---- Injection (PrivEsc) ----
    for i in (threat.get('injection_indicators') or []):
        if i.get('confidence', 'low') == 'low':
            continue
        add('privilege-escalation',
            'injection',
            f"{i.get('api', '?')} "
            f"[{i.get('mitre', '?')}, {i.get('confidence', '?')}]",
            i.get('confidence', 'medium'))
    # ---- Anti-debug (Defense Evasion) ----
    for a in (threat.get('anti_debug_indicators') or []):
        if a.get('confidence', 'low') == 'low':
            continue
        add('defense-evasion',
            'anti-debug',
            f"{a.get('indicator', '?')} "
            f"[{a.get('mitre', '?')}, {a.get('confidence', '?')}]",
            a.get('confidence', 'medium'))
    # ---- Shellcode (Defense Evasion) ----
    for s in (threat.get('shellcode_indicators') or [])[:5]:
        add('defense-evasion',
            'shellcode',
            f"{s.get('pattern', '?')} at {s.get('addr', '?')}",
            s.get('confidence', 'medium'))
    # ---- Known malware artifacts — classify by role ----
    susp = threat.get('suspicious_strings') or []
    known = [s for s in susp if s.get('kind') == 'known_malware']
    for k in known[:5]:
        artifact = k.get('artifact', '?')
        low = artifact.lower()
        # Encryption marker / ransomware note -> Impact
        if any(kw in low for kw in
                ('.txt', 'readme', 'ransom', 'decrypt', '.lock',
                 'qeriuwjhrf', '.crypt', 'how_to')):
            phase = 'impact'
        # Network string -> C2
        elif any(kw in low for kw in
                  ('http', '://', '.com', '.net', '.org', 'www.', '.onion')):
            phase = 'c2'
        # Executable / script drop -> Execution
        elif any(kw in low for kw in
                  ('.exe', '.dll', '.bat', '.ps1', '.vbs', '.js', '.jar')):
            phase = 'execution'
        else:
            phase = 'execution'
        add(phase,
            'artifact',
            f"{k.get('malware_family', '?')}: {artifact[:80]}",
            k.get('confidence', 'high'))
    # ---- Behavioral strings — map by kind ----
    behavioral_phases = {
        'cmdline': 'execution',
        'shell': 'execution',
        'antirecovery': 'impact',
        'lateral': 'lateral-movement',
        'creds': 'credential-access',
        'sqlish': 'collection',
    }
    per_kind: Dict[str, int] = defaultdict(int)
    for b in susp:
        kind = b.get('kind', '')
        phase = behavioral_phases.get(kind)
        if not phase:
            continue
        per_kind[kind] += 1
        if per_kind[kind] > 5:
            continue
        add(phase,
            f'behavioral:{kind}',
            b.get('string', '')[:80],
            'medium')
    # ---- Network IOCs -> C2 ----
    iocs = threat.get('iocs') or {}
    for url in (iocs.get('urls') or [])[:3]:
        add('c2', 'url', url.get('value', '?')[:100], 'medium')
    shown_domains = 0
    for d in (iocs.get('domains') or []):
        val = str(d.get('value', '?'))
        if val.rsplit('.', 1)[-1].lower() in SOURCE_FILE_TLDS:
            continue
        add('c2', 'domain', val, 'low')
        shown_domains += 1
        if shown_domains >= 3:
            break
    for ip in (iocs.get('ips') or [])[:3]:
        add('c2', 'ip', ip.get('value', '?'), 'medium')
    # ---- Embedded executables in resources -> Execution ----
    resources = re_ctx.get('resources') or []
    exec_res = [r for r in resources
                if r.get('magic') in ('PE_EXECUTABLE', 'ELF_EXECUTABLE')]
    for r in exec_res[:3]:
        path = '/'.join(str(p) for p in (r.get('path') or []))
        add('execution',
            'resource',
            f"Embedded {r.get('magic', '?')} in {path} "
            f"({r.get('size', 0)} bytes)",
            'high')
    # ---- Order and dedupe ----
    ordered: List[Dict] = []
    for phase in _PHASE_ORDER:
        steps = phases.get(phase) or []
        if not steps:
            continue
        seen = set()
        unique = []
        for st in steps:
            key = (st['kind'], st['detail'])
            if key in seen:
                continue
            seen.add(key)
            unique.append(st)
        ordered.append({
            'phase': phase,
            'label': _PHASE_LABEL[phase],
            'steps': unique,
        })
    if not ordered:
        summary = "No attack chain signals detected."
    else:
        summary = " -> ".join(p['label'] for p in ordered)
    return {
        'phases': ordered,
        'summary': summary,
        'coverage': len(ordered),
    }
def render_attack_chain(chain: Dict) -> str:
    """Render chain as text (used by reporting + future TUI)."""
    if not chain or not chain.get('phases'):
        return "No attack chain signals detected."
    out = []
    for phase in chain['phases']:
        out.append(f"[{phase['label']}]")
        for step in phase['steps']:
            conf = step.get('confidence', '?')
            out.append(f"  - {step['detail']}  ({conf})")
        out.append("")
    return "\n".join(out)
