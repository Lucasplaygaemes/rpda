"""Function ranking by analyst interest.
Transforms rpda from "list of findings" to "where to start".
Each function gets a score based on:
  - known malware artifacts referencing it  (heaviest)
  - behavioral string references
  - suspicious API usage (injection / persistence / anti-debug)
  - proximity to entry point (closer = executes earlier)
  - vulnerability findings
  - complexity (more complex = worth reviewing)
  - reachability (unreachable = less interesting)
Produces a sorted list suitable for the "START HERE" section.
"""
from collections import defaultdict
from typing import Dict, List, Optional

_SCORED_BEHAVIORAL_KINDS = frozenset({
    'antirecovery', 'lateral', 'cmdline', 'shell', 'creds', 'sqlish',
})
_MAX_RANKED = 25


def compute_interest_scores(analysis_results: Dict, analyzer) -> List[Dict]:
    """Return ranked list of {function, address, score, reasons}."""
    threat = analysis_results.get('threat_analysis') or {}
    path_map = getattr(analyzer, '_path_to_entry', {}) or {}
    artifacts_by_func: Dict[str, List[str]] = defaultdict(list)
    behavioral_by_func: Dict[str, List[str]] = defaultdict(list)

    for s in (threat.get('suspicious_strings') or []):
        kind = s.get('kind', '')
        text = s.get('string', '')
        refs = s.get('referenced_by') or []
        for ref in refs:
            if not ref:
                continue
            if kind == 'known_malware':
                artifacts_by_func[ref].append(text[:60])
            elif kind in _SCORED_BEHAVIORAL_KINDS:
                behavioral_by_func[ref].append(f"{kind}:{text[:40]}")

    api_by_func: Dict[str, List[str]] = defaultdict(list)
    for ind in (threat.get('injection_indicators') or []):
        for c in (ind.get('called_in') or []):
            name = c.get('name', '') if isinstance(c, dict) else ''
            if name:
                api_by_func[name].append(f"injection:{ind.get('api', '?')}")

    for ind in (threat.get('persistence_indicators') or []):
        for ref in (ind.get('referenced_by') or []):
            name = ref.get('name', '') if isinstance(ref, dict) else ''
            if name:
                api_by_func[name].append(f"persistence:{ind.get('indicator', '?')}")

    for ind in (threat.get('anti_debug_indicators') or []):
        for c in (ind.get('called_in') or []):
            name = c.get('name', '') if isinstance(c, dict) else ''
            if name:
                api_by_func[name].append(f"anti-debug:{ind.get('indicator', '?')}")

    scores: List[Dict] = []
    for fn in analysis_results.get('functions', []):
        is_dc = hasattr(fn, 'name')
        func_name = getattr(fn, 'name', '') if is_dc else fn.get('name', '')
        func_addr = getattr(fn, 'address', '') if is_dc else fn.get('address', '')
        reachable = getattr(fn, 'reachable', True) if is_dc else fn.get('reachable', True)
        complexity = getattr(fn, 'complexity', 0) if is_dc else fn.get('complexity', 0)
        vulns = getattr(fn, 'vulnerabilities', []) if is_dc else fn.get('vulnerabilities', [])

        score = 0.0
        reasons: List[str] = []

        # Known malware artifacts
        arts = (artifacts_by_func.get(func_name, [])
                + artifacts_by_func.get(func_addr, []))
        if arts:
            score += 50 + min(len(arts) * 5, 20)
            reasons.append(f"references {len(arts)} malware artifact(s)")

        # Behavioral strings
        behav = (behavioral_by_func.get(func_name, [])
                 + behavioral_by_func.get(func_addr, []))
        if behav:
            score += 25 + min(len(behav) * 3, 15)
            reasons.append(f"references {len(behav)} behavioral string(s)")

        # Suspicious API usage
        apis = (api_by_func.get(func_name, [])
                + api_by_func.get(func_addr, []))
        if apis:
            score += 20 + min(len(apis) * 2, 10)
            uniq = sorted({a.split(':')[0] for a in apis})
            reasons.append(f"uses {', '.join(uniq)}")

        # Proximity to entry
        if func_addr in path_map:
            dist, _ = path_map[func_addr]
            if 0 < dist <= 5:
                score += (6 - dist) * 8
                reasons.append(f"{dist} hop(s) from entry")

        # Reachability
        if not reachable:
            score -= 15
            reasons.append("not reachable")

        # Complexity
        if complexity > 0:
            score += min(complexity * 0.5, 10)

        # Live vulnerability findings
        live_vulns = []
        for v in vulns:
            suppressed = (getattr(v, 'suppressed_by', None) if is_dc
                          else (v.get('suppressed_by') if isinstance(v, dict) else None))
            if not suppressed:
                live_vulns.append(v)
        if live_vulns:
            score += min(len(live_vulns) * 3, 12)
            reasons.append(f"{len(live_vulns)} vulnerability finding(s)")

        if score > 0:
            scores.append({
                'function': func_name,
                'address': func_addr,
                'score': round(score, 1),
                'reasons': reasons,
            })

    scores.sort(key=lambda x: -x['score'])
    limit = getattr(analyzer, 'max_ranked', _MAX_RANKED)
    if not isinstance(limit, int) or limit < 1:
        limit = _MAX_RANKED
    return scores[:limit]
