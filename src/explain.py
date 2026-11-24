"""--explain: human-auditable verdict reasoning.
ASCII-only markers for maximum terminal compatibility:
  [+]  signal present and counted
  [ ]  signal absent or not counted
  [!]  consistency warning
"""
import re
from typing import Dict, List, Optional
from .config import logger
from .constants import INSTALLER_FRAMEWORKS
# Behavioral string kinds that contribute to score (weight >= 5).
# Excludes low-signal kinds: format(1), paths(2), debug(1).
_SCORED_BEHAVIORAL_KINDS = frozenset({
    'antirecovery', 'lateral', 'cmdline', 'shell', 'creds', 'sqlish',
})
def generate_explanation(analysis_results: Dict, analyzer) -> str:
    """Render the full verdict chain. Pure formatting, no side effects."""
    threat = analysis_results.get('threat_analysis') or {}
    profile = analysis_results.get('profile') or {}
    stats = analysis_results.get('statistics') or {}
    mitigations = (
        analysis_results.get('mitigations')
        or (analyzer.mitigations if analyzer else {})
        or {}
    )
    verdict = threat.get('verdict', 'UNKNOWN')
    score = threat.get('score', 0.0)
    evidence = threat.get('evidence_support', 0)
    confidence = _confidence_label(evidence, score, verdict,
                                   threat.get('overlay_kind') == 'authenticode')
    W = 80
    out: List[str] = []
    out.append("=" * W)
    out.append(f" EXPLAINED VERDICT: {verdict} (score {score:.1f}/100)")
    out.append(f" Evidence support: {evidence}   Confidence: {confidence}")
    out.append("=" * W)
    out.append("")
    out.extend(_step_profile(profile, mitigations))
    out.extend(_step_vulns(stats, analysis_results.get('suppressed_log') or []))
    out.extend(_step_signals(threat, profile))
    out.extend(_step_score(threat))
    out.extend(_step_verdict(verdict, score))
    out.extend(_step_playbooks(threat, profile, analyzer))
    out.extend(_step_consistency(threat, profile))
    return "\n".join(out)
# ----------------------------------------------------------------------
# Confidence label
# ----------------------------------------------------------------------
def _confidence_label(evidence: int, score: float, verdict: str,
                      has_auth: bool = False) -> str:
    if verdict == 'NORMAL':
        # NORMAL with no evidence is HIGH; with 1-2 evidence (usually
        # IOCs in a signed tool) is MEDIUM.
        if evidence == 0:
            return 'HIGH'
        return 'MEDIUM'
    if verdict in ('LIKELY_MALWARE', 'POSSIBLY_INFECTED'):
        if evidence >= 3:
            return 'HIGH'
        if evidence >= 1:
            return 'MEDIUM'
        return 'LOW'
    if verdict == 'SUSPICIOUS':
        return 'MEDIUM' if evidence >= 1 else 'LOW'
    return 'MEDIUM'
# ----------------------------------------------------------------------
# STEP 1
# ----------------------------------------------------------------------
def _step_profile(profile: Dict, mitigations: Dict) -> List[str]:
    lines = ["STEP 1 — BINARY PROFILE", ""]
    lang = profile.get('language', '?')
    fw = profile.get('framework') or '—'
    conf = profile.get('confidence', '?')
    lines.append(f"  Language : {lang} ({conf} confidence)")
    lines.append(f"  Framework: {fw}")
    indicators = profile.get('indicators') or []
    if indicators:
        lines.append("  Indicators:")
        for ind in indicators[:8]:
            lines.append(f"    * {ind}")
    lines.append("")
    lines.append(
        f"  Mitigations: PIE={mitigations.get('pie')}  "
        f"NX={mitigations.get('nx')}  "
        f"Canary={mitigations.get('canary')}  "
        f"RELRO={mitigations.get('relro', '?')}  "
        f"Fortify={mitigations.get('fortify')}")
    lines.append("")
    lines.append("  Consequence:")
    if fw == 'dotnet_serial_io':
        lines.append("    * .NET firmware tool -> SERIAL_IO/FILE_IO/CONSOLE_IO benign.")
        lines.append("    * Playbook 'legit_firmware_tool' is applicable.")
    elif lang == 'dotnet':
        lines.append("    * .NET -> FILE_IO/SERIAL_IO/CONSOLE_IO treated as benign.")
        lines.append("    * DOTNET_NOISE_PATTERNS excluded from shellcode scan.")
    elif fw in INSTALLER_FRAMEWORKS:
        lines.append(f"    * Installer ({fw}) -> packing/IOC/shellcode caps applied.")
        lines.append("    * Playbook 'legit_installer' is applicable.")
    else:
        lines.append("    * No framework-specific suppressions.")
    lines.append("")
    return lines
# ----------------------------------------------------------------------
# STEP 2
# ----------------------------------------------------------------------
def _step_vulns(stats: Dict, suppressed_log: List[Dict]) -> List[str]:
    lines = ["STEP 2 — VULNERABILITY FILTER", ""]
    total = stats.get('total_vulnerabilities', 0)
    suppressed = stats.get('suppressed_findings', 0)
    raw = total + suppressed
    lines.append(f"  Raw findings: {raw}")
    lines.append(f"  Suppressed  : {suppressed}")
    if suppressed > 0 and suppressed_log:
        groups: Dict[str, int] = {}
        for e in suppressed_log:
            cat = e.get('category', '?')
            groups[cat] = groups.get(cat, 0) + 1
        for cat in sorted(groups, key=lambda c: -groups[c]):
            lines.append(f"    |- {cat:<12} x {groups[cat]:<3}")
    lines.append(f"  After filter: {total}")
    if total == 0 and suppressed > 0:
        lines.append("    `- All raw findings classified as benign capacities.")
    elif total == 0:
        lines.append("    `- No vulnerability patterns matched.")
    lines.append("")
    return lines
# ----------------------------------------------------------------------
# STEP 3
# ----------------------------------------------------------------------
def _step_signals(threat: Dict, profile: Dict) -> List[str]:
    lines = ["STEP 3 — THREAT SIGNALS", ""]
    fw = profile.get('framework') or ''
    lang = profile.get('language', 'c')
    is_installer = fw in INSTALLER_FRAMEWORKS
    reasons = threat.get('reasons') or []
    checks = [
        ("IOCs",          _signal_iocs(threat, reasons, is_installer, lang)),
        ("Crypto",        _signal_crypto(threat, reasons, is_installer)),
        ("Shellcode",     _signal_shellcode(threat, reasons, lang)),
        ("Packing",       _signal_packing(threat, reasons, is_installer)),
        ("Persistence",   _signal_persistence(threat, reasons)),
        ("Anti-debug",    _signal_antidebug(threat, reasons, is_installer)),
        ("Injection",     _signal_injection(threat, reasons)),
        ("Mutexes",       _signal_mutexes(threat, reasons)),
        ("Behavioral",    _signal_behavioral(threat, reasons, is_installer)),
        ("Known malware", _signal_known_malware(threat, reasons)),
        ("Authenticode",  _signal_authenticode(threat, reasons)),
    ]
    for label, info in checks:
        marker = '[+]' if info.get('present') else '[ ]'
        value = info.get('value', 'none')
        lines.append(f"  {marker} {label:<14} {value}")
        for note in info.get('notes', []):
            lines.append(f"        `- {note}")
        for path_show in info.get('paths', []):
            lines.append(f"        -> {path_show}")
    lines.append("")
    return lines
# ----------------------------------------------------------------------
# Signal probes
# ----------------------------------------------------------------------
def _signal_iocs(threat, reasons, is_installer, lang) -> Dict:
    iocs = threat.get('iocs') or {}
    n_u = len(iocs.get('urls') or [])
    n_i = len(iocs.get('ips') or [])
    n_d = len(iocs.get('domains') or [])
    n = n_u + n_i + n_d
    if n == 0:
        return {'present': False, 'value': 'none', 'notes': []}
    notes = []
    if is_installer:
        notes.append("Cap: +5 (installer payload leaks strings)")
    elif lang == 'dotnet':
        notes.append("Cap: +15 (.NET framework)")
    else:
        notes.append("Cap: +25 (native)")
    if any(r.startswith('IOCs') for r in reasons):
        notes.append("Contributed to score")
    else:
        notes.append("Zeroed (no score contribution)")
    return {
        'present': True,
        'value': f'{n_u} URLs, {n_i} IPs, {n_d} domains',
        'notes': notes,
    }
def _signal_crypto(threat, reasons, is_installer) -> Dict:
    crypto = threat.get('crypto_detected') or []
    if not crypto:
        return {'present': False, 'value': 'none',
                'notes': ['RSA public exponent excluded (ubiquitous)']}
    algos = [c.get('algo', '?') for c in crypto]
    notes = []
    if is_installer:
        notes.append("Zeroed (installer - crypto expected in stub)")
    elif any(r.startswith('crypto:') for r in reasons):
        notes.append("Contributed to score (cap +10)")
    else:
        notes.append("Present but no score contribution")
    return {'present': True, 'value': ', '.join(algos), 'notes': notes}
def _signal_shellcode(threat, reasons, lang) -> Dict:
    sc = threat.get('shellcode_indicators') or []
    if not sc:
        notes = []
        if lang == 'dotnet':
            notes.append("DOTNET_NOISE_PATTERNS filtered")
        return {'present': False, 'value': 'none', 'notes': notes}
    high = sum(1 for s in sc if s.get('confidence') == 'high')
    med = sum(1 for s in sc if s.get('confidence') == 'medium')
    return {'present': True,
            'value': f'{len(sc)} pattern(s)',
            'notes': [f'Confidence split: high={high}, medium={med}']}
def _signal_packing(threat, reasons, is_installer) -> Dict:
    if not threat.get('is_packed', False):
        return {'present': False, 'value': 'none', 'notes': []}
    packer = threat.get('packer_name') or 'unknown'
    notes = []
    if is_installer:
        notes.append("Expected for installer stub - zero contribution")
    else:
        notes.append("Contributed +30")
    return {'present': True, 'value': packer, 'notes': notes}
def _signal_persistence(threat, reasons) -> Dict:
    items = threat.get('persistence_indicators') or []
    if not items:
        return {'present': False, 'value': 'none', 'notes': []}
    high = sum(1 for p in items if p.get('confidence') == 'high')
    return {'present': True,
            'value': f'{len(items)} indicator(s) (high={high})',
            'notes': ['Weighted by confidence tier']}
def _signal_antidebug(threat, reasons, is_installer) -> Dict:
    items = threat.get('anti_debug_indicators') or []
    if not items:
        return {'present': False, 'value': 'none', 'notes': []}
    counted = [
        i for i in items
        if i.get('confidence') in ('high', 'medium')
        or i.get('reachable_refs')
        or i.get('called_in')
    ]
    if not counted:
        return {
            'present': False,
            'value': 'none',
            'notes': [f'{len(items)} item(s) found but none counted (no XRef)'],
        }
    notes = []
    if len(counted) < len(items):
        notes.append(f'{len(items) - len(counted)} with no XRef -> excluded')
    if is_installer and len(counted) <= 2:
        notes.append("Installer with <=2 indicators -> zeroed")
    return {'present': True,
            'value': f'{len(counted)}/{len(items)} counted',
            'notes': notes}
def _signal_injection(threat, reasons) -> Dict:
    items = threat.get('injection_indicators') or []
    if not items:
        return {'present': False, 'value': 'none', 'notes': []}
    counted = [
        i for i in items
        if i.get('confidence') in ('high', 'medium')
        or i.get('called_in')
        or i.get('reachable_calls')
    ]
    if not counted:
        return {
            'present': False,
            'value': 'none',
            'notes': [f'{len(items)} API(s) imported but none reachable/ref\'d'],
        }
    high = sum(1 for i in counted if i.get('confidence') == 'high')
    notes = []
    if len(counted) < len(items):
        notes.append(f'{len(items) - len(counted)} API(s) excluded (no XRef)')
    return {'present': True,
            'value': f'{len(counted)} API(s) (high={high})',
            'notes': notes}
def _signal_mutexes(threat, reasons) -> Dict:
    iocs = threat.get('iocs') or {}
    mutexes = iocs.get('mutexes') or []
    if not mutexes:
        return {'present': False, 'value': 'none', 'notes': []}
    return {'present': True,
            'value': f'{len(mutexes)} mutex(es)',
            'notes': ['Fixed contribution: +5']}
def _signal_behavioral(threat, reasons, is_installer) -> Dict:
    susp = threat.get('suspicious_strings') or []
    scored = [
        s for s in susp
        if s.get('kind') in _SCORED_BEHAVIORAL_KINDS
    ]
    scored_kinds = {s.get('kind') for s in scored}
    if not scored_kinds:
        return {'present': False, 'value': 'none', 'notes': []}
    notes = []
    if is_installer:
        notes.append("Cap: +5 (installer runtime strings)")
    else:
        notes.append("Cap: +40")
    # Informational: kinds detected but not scored
    all_kinds = {s.get('kind') for s in susp if s.get('kind')}
    unscored = all_kinds - scored_kinds - {'known_malware'}
    if unscored:
        notes.append(f'Ignored (low weight): {", ".join(sorted(unscored))}')
    paths = []
    for s in scored[:3]:
        pi = s.get('path_to_entry')
        if not pi:
            continue
        dist = pi.get('distance', 0)
        path = pi.get('path') or []
        if 0 < len(path) <= 5:
            path_str = ' -> '.join(path)
        elif len(path) > 5:
            path_str = ' -> '.join(path[:3]) + ' -> ... -> ' + path[-1]
        else:
            path_str = '?'
        txt = (s.get('string') or s.get('kind') or '?')[:30]
        paths.append(f"{txt}: {path_str} ({dist}h)")
    return {'present': True,
            'value': ', '.join(sorted(scored_kinds)),
            'notes': notes,
            'paths': paths}
def _signal_known_malware(threat, reasons) -> Dict:
    susp = threat.get('suspicious_strings') or []
    known = [s for s in susp if s.get('kind') == 'known_malware']
    if not known:
        return {'present': False, 'value': 'none', 'notes': []}
    families = sorted({s.get('malware_family', '?') for s in known})
    paths = []
    for k in known[:3]:
        pi = k.get('path_to_entry')
        if not pi:
            continue
        dist = pi.get('distance', 0)
        path = pi.get('path') or []
        if 0 < len(path) <= 5:
            path_str = ' -> '.join(path)
        elif len(path) > 5:
            path_str = ' -> '.join(path[:3]) + ' -> ... -> ' + path[-1]
        else:
            path_str = '?'
        paths.append(f"{k.get('artifact', '?')}: {path_str} ({dist}h)")
    return {'present': True,
            'value': ', '.join(families),
            'notes': [f'{len(known)} artifact(s) matched - +80 fixed'],
            'paths': paths}
def _signal_authenticode(threat, reasons) -> Dict:
    kind = threat.get('overlay_kind') or 'none'
    size = threat.get('overlay_size', 0) or 0
    if kind != 'authenticode':
        return {'present': False, 'value': 'none', 'notes': []}
    delta: Optional[int] = None
    for r in reasons:
        m = re.match(r'authenticode-signed\s*\((-?\d+)\s*from', r)
        if m:
            delta = int(m.group(1))
            break
    notes = [
        f"Certificate-table marker detected ({size} bytes); "
        "signature integrity and signer trust were not validated"]
    if delta is not None:
        notes.append(f"Penalty applied: {delta:+d}")
    else:
        notes.append("No score adjustment was made based on this marker")
    return {
        'present': True,
        'value': 'certificate table present; unverified',
        'notes': notes,
    }
# ----------------------------------------------------------------------
# STEP 4
# ----------------------------------------------------------------------
def _step_score(threat: Dict) -> List[str]:
    lines = ["STEP 4 — SCORE COMPUTATION", ""]
    reasons = threat.get('reasons') or []
    final = threat.get('score', 0.0)
    breakdown = threat.get('score_breakdown') or {}
    if breakdown:
        lines.append("  Contributions (exact):")
        for cat, w in sorted(breakdown.items(), key=lambda kv: -abs(kv[1])):
            lines.append(f"    {w:>+7.1f}  {cat}")
        lines.append("")
        lines.append(f"  FINAL: {final:.1f}")
        lines.append("")
        return lines
    fixed_subtotal = 0.0
    varies_count = 0
    lines.append("  Contributions (best-effort):")
    for r in reasons:
        w = _infer_fixed_weight(r)
        if w is not None:
            lines.append(f"    {w:>+7.1f}  {r}")
            fixed_subtotal += w
        else:
            lines.append(f"    {'varies':>7}  {r}")
            varies_count += 1
    lines.append("")
    residual = final - fixed_subtotal
    lines.append(f"  Fixed subtotal      : {fixed_subtotal:+.1f}")
    if varies_count > 0:
        lines.append(f"  Context-dependent   : {residual:+.1f}  "
                     f"({varies_count} reason(s) with variable weight)")
    lines.append(f"  FINAL               : {final:.1f}")
    lines.append("")
    lines.append("  Note: 'varies' indicates a profile-dependent weight.")
    lines.append("        See STEP 3 for the applicable cap.")
    lines.append("")
    return lines
def _infer_fixed_weight(reason: str) -> Optional[float]:
    r = reason.strip()
    m = re.match(r'authenticode-signed\s*\((-?\d+)\s*from', r)
    if m:
        return float(m.group(1))
    if re.match(r'mutexes:\s*\d+', r):
        return 5.0
    if r.startswith('known malware artifacts:'):
        return 80.0
    if r.startswith('packed:'):
        return 30.0
    if r.startswith('entry point in anomalous section'):
        return 20.0
    if 'overlay:' in r and 'embedded executable' in r:
        return 20.0
    if r.startswith('no modern mitigations'):
        return 5.0
    if r.startswith('crypto + network'):
        return 15.0
    return None
# ----------------------------------------------------------------------
# STEP 5
# ----------------------------------------------------------------------
def _step_verdict(verdict: str, score: float) -> List[str]:
    lines = ["STEP 5 — VERDICT", ""]
    if score >= 70:
        rule = "score >= 70 -> LIKELY_MALWARE"
    elif score >= 41:
        rule = "41 <= score < 70 -> POSSIBLY_INFECTED / SUSPICIOUS"
    elif score >= 21:
        rule = "21 <= score < 41 -> SUSPICIOUS"
    else:
        rule = "score < 21 -> NORMAL"
    lines.append(f"  {rule}")
    lines.append(f"  Result: {verdict} ({score:.1f}/100)")
    lines.append("")
    return lines
# ----------------------------------------------------------------------
# STEP 6
# ----------------------------------------------------------------------
def _step_playbooks(threat: Dict, profile: Dict, analyzer) -> List[str]:
    lines = ["STEP 6 — PLAYBOOK MATCH", ""]
    try:
        signals = analyzer._extract_signals_from_threat(threat, profile=profile)
    except Exception as e:
        logger.debug(f"explain: signal derivation failed: {e}")
        signals = set()
    matched_by_name = {
        m.get('name'): m for m in (threat.get('playbook_matches') or [])
    }
    playbooks = getattr(analyzer, '_playbooks', []) or []
    for pb in playbooks:
        name = pb.get('name', '?')
        category = pb.get('category', '?')
        if name in matched_by_name:
            m = matched_by_name[name]
            conf = m.get('confidence', 0)
            sigs = m.get('matched_signals', [])
            lines.append(f"  [+] {category} ({conf:.2f})")
            lines.append(f"      matched: {', '.join(sigs) or '(none)'}")
        else:
            reason = _playbook_fail_reason(pb, signals)
            lines.append(f"  [ ] {category}")
            if reason:
                lines.append(f"      failed: {reason}")
    lines.append("")
    return lines
def _playbook_fail_reason(pb: Dict, signals: set) -> Optional[str]:
    when_absent = pb.get('when_absent') or []
    forbidden = [s for s in when_absent if s in signals]
    if forbidden:
        return f"forbidden signals present: {', '.join(forbidden)}"
    if 'requires_all' in pb:
        for cond in pb['requires_all']:
            if isinstance(cond, str):
                if cond not in signals:
                    return f"missing required: {cond}"
            elif isinstance(cond, dict) and 'any_of' in cond:
                if not any(s in signals for s in cond['any_of']):
                    return f"missing any_of: {cond['any_of']}"
    elif 'requires_any' in pb:
        required = pb.get('requires_any') or []
        matched = [r for r in required if r in signals]
        min_sig = int(pb.get('min_signals', 1))
        if len(matched) < min_sig:
            return f"only {len(matched)} of {min_sig} required signals"
    return None
# ----------------------------------------------------------------------
# STEP 7 — CONSISTENCY
# ----------------------------------------------------------------------
def _step_consistency(threat: Dict, profile: Dict) -> List[str]:
    lines = ["CONSISTENCY CHECK", ""]
    checks = []
    lang = profile.get('language', '?')
    fw = profile.get('framework') or ''
    if lang == 'dotnet' and threat.get('shellcode_indicators'):
        high = [s for s in threat['shellcode_indicators']
                if s.get('confidence') == 'high']
        if high:
            checks.append("[!] shellcode with high confidence in .NET binary - "
                          "possible embedded native stub")
        else:
            checks.append("[+] shellcode findings are low/medium only (consistent with .NET)")
    if fw in INSTALLER_FRAMEWORKS and threat.get('injection_indicators'):
        high = [i for i in threat['injection_indicators']
                if i.get('confidence') == 'high']
        if high:
            checks.append("[!] injection APIs with high confidence in installer - review")
        else:
            checks.append("[+] injection findings are low/medium only (consistent with installer)")
    evidence = threat.get('evidence_support', 0)
    verdict = threat.get('verdict')
    if evidence >= 3 and verdict == 'NORMAL':
        checks.append("[!] NORMAL verdict with evidence_support >= 3 - possible misclassification")
    elif evidence == 0 and verdict in ('LIKELY_MALWARE', 'POSSIBLY_INFECTED'):
        checks.append("[!] malware verdict with evidence_support = 0 - heuristic-only")
    else:
        checks.append("[+] Verdict and evidence_support are consistent")
    if not checks:
        checks.append("[+] No contradictions detected")
    for c in checks:
        lines.append(f"  {c}")
    lines.append("")
    return lines

