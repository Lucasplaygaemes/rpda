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
from .analyzer import ReverseEngineerAnalyzer
def run_batch_mode(directory: str, output_dir: str,
                   rules_dir: Optional[str] = None,
                   max_functions: int = 1000) -> Dict:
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
            with ReverseEngineerAnalyzer(
                    str(sample), output_dir=str(sample_out),
                    rules_dir=rules_dir) as analyzer:
                analyzer.max_functions = max_functions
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

