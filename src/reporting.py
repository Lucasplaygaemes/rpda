"""Saídas: relatórios, resume, JSON, YARA, Ghidra, harnesses de fuzzing e comparação."""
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
class ReportMixin:
    @staticmethod
    def _finding_identity(vd: dict) -> str:
        snippet = re.sub(r'\s+', ' ', (vd.get('line_content') or '').strip())
        snippet = re.sub(r'0x[0-9a-fA-F]+', '0xADDR', snippet)
        snippet = re.sub(r'\b\d+\b', 'N', snippet)
        key = (vd.get('function_name') or '') + '|' + \
              (str(vd.get('type') or '')) + '|' + snippet
        return hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]

    @staticmethod
    def _path_status_suffix(finding: Dict, analysis_results: Dict) -> Optional[str]:
        """Return explanatory suffix when path_to_entry is missing.
        Distinguishes:
          - export referenced by host (dynamically invoked)
          - not reachable from PE entry
          - None if path_to_entry exists (no suffix needed)
        """
        if finding.get('path_to_entry'):
            return None
        refs = finding.get('referenced_by') or []
        if not refs:
            return None
        re_ctx = analysis_results.get('re_context') or {}
        export_names = {
            ep.get('name') for ep in (re_ctx.get('entrypoints') or [])
            if ep.get('kind') == 'export'
        }
        if not export_names:
            return '(not reachable from PE entry)'
        for ref in refs:
            short = ref.split('.')[-1] if ref else ''
            if (short in export_names or ref in export_names
                    or any(exp and exp in ref for exp in export_names)):
                return '(export - dynamically invoked by host)'
        return '(not reachable from PE entry)'

    def _run_subdir(self, binary_name: str, sha256: Optional[str]) -> Path:
        """Return versioned subfolder for this binary: <name>_<sha12>."""
        safe = re.sub(r'[^A-Za-z0-9_.-]', '_', binary_name or 'binary')
        short = (sha256 or 'unknown')[:12]
        sub = self.output_dir / f"{safe}_{short}"
        sub.mkdir(parents=True, exist_ok=True)
        return sub
    def _next_run_paths(self, tag: Optional[str] = None
                        ) -> Tuple[Path, Path, Path]:
        """Return (json, txt, resume) paths for the next run in self.output_dir.
        First run without tag:   analysis.json / analysis.txt / resume.txt
        Second run without tag:  analysis1.json / ...
        First run with tag 'x':  analysis-x.json / ...
        Second run with tag 'x': analysis-x1.json / ...
        """
        self.output_dir.mkdir(parents=True, exist_ok=True)
        tag_part = f"-{tag}" if tag else ""
        i = 0
        while True:
            suf = str(i) if i > 0 else ""
            stem = f"analysis{tag_part}{suf}"
            json_p = self.output_dir / f"{stem}.json"
            txt_p = self.output_dir / f"{stem}.txt"
            resume_p = self.output_dir / f"resume{tag_part}{suf}.txt"
            if not any(p.exists() for p in (json_p, txt_p, resume_p)):
                return json_p, txt_p, resume_p
            i += 1
    def _group_findings(self, vulns: List[Any]) -> List[Dict]:
        groups: Dict[str, List[Any]] = defaultdict(list)
        for v in vulns:
            vd = asdict(v) if is_dataclass(v) else v
            groups[self._finding_identity(vd)].append(vd)
        out = []
        for key, vs in groups.items():
            first = dict(vs[0])
            first['occurrences'] = len(vs)
            first['lines'] = sorted({v.get('line_number', 0) for v in vs})
            out.append(first)
        return out
    def _group_suppressed(self) -> List[Dict]:
        groups: Dict[str, Dict] = {}
        for entry in getattr(self, '_suppressed_log', []):
            key = f"{entry.get('category', '?')}|{entry.get('reason', '?')}"
            if key not in groups:
                groups[key] = {
                    'category': entry.get('category', '?'),
                    'reason': entry.get('reason', '?'),
                    'count': 0,
                    'examples': [],
                }
            groups[key]['count'] += 1
            if len(groups[key]['examples']) < 5:
                groups[key]['examples'].append({
                    'function': entry.get('function', '?'),
                    'line': entry.get('line', 0),
                    'snippet': entry.get('snippet', '')[:120],
                })
        return list(groups.values())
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
                if v.get('suppressed_by'):
                    continue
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
                if vd.get('suppressed_by'):
                    continue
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
            vuln_types = ', '.join(sorted(set(str(v['type']) for v in high)))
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
                    if v.get('suppressed_by'):
                        continue
                    if v.get('confidence', 0) < 0.5:
                        continue
                    ident = self._finding_identity(v)
                    out[ident] = {
                        'function': fname,
                        'type': str(v.get('type')),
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
        meta_lines.append(f'        date = "{time.strftime("%Y-%m-%d")}"')
        strings_block: List[str] = []
        strong_groups: List[str] = []
        weak_groups: List[str] = []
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
        for sc in (threat.get('shellcode_indicators') or [])[:4]:
            hexstr = sc.get('hex') or ''
            if hexstr and len(hexstr) >= 4:
                strings_block.append(
                    f'        $shellcode_{idx} = {{ {hexstr} }}')
                idx += 1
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
            header = [f'rule {name}', '{'] + meta_lines + [
                '', '    // No sufficiently unique IOC strings found.',
                '    condition:', '        false', '}',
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
        if not condition_parts:
            condition = 'any of them'
        else:
            condition = ' or '.join(condition_parts)
        rule_lines = [f'rule {name}', '{'] + meta_lines + [
            '', '    strings:',
        ] + strings_block + [
            '', '    condition:', f'        {condition}', '}',
        ]
        return '\n'.join(rule_lines) + '\n'
    def generate_resume_file(self, analysis_results: Dict,
                             filename: str = "resume.txt",
                             path: Optional[Any] = None) -> str:
        min_conf = self.resume_min_confidence
        max_findings = self.resume_max_findings
        max_code = self.resume_max_code_lines
        func_by_name = {f.name: f for f in analysis_results.get('functions', [])}
        all_findings = []
        for func in analysis_results.get('functions', []):
            for v in func.vulnerabilities:
                if v.suppressed_by:
                    continue
                if v.confidence > min_conf:
                    all_findings.append(v)
        all_findings.sort(key=lambda v: (v.severity, v.confidence), reverse=True)
        top = all_findings[:max_findings]
        mitigations = analysis_results.get('mitigations') or self.mitigations or {}
        strings = analysis_results.get('interesting_strings', [])
        decrypted = analysis_results.get('decrypted_strings', [])
        profile = analysis_results.get('profile', {})
        stats = analysis_results.get('statistics', {})
        lines = []
        lines.append("=" * 80)
        lines.append("RESUME — TOP FINDINGS")
        lines.append("=" * 80)
        bin_info = analysis_results.get('binary_info', {})
        lines.append(f"Binary    : {bin_info.get('name', '?')}")
        lines.append(f"Path      : {bin_info.get('path', '?')}")
        lines.append(f"Timestamp : {analysis_results.get('timestamp', '?')}")
        lines.append(
            f"Profile   : language={profile.get('language', '?')} "
            f"framework={profile.get('framework') or '—'} "
            f"({profile.get('confidence', '?')})")
        lines.append(
            f"Mitigations: PIE={'yes' if mitigations.get('pie') else 'no'}  "
            f"NX={'yes' if mitigations.get('nx') else 'no'}  "
            f"Canary={'yes' if mitigations.get('canary') else 'no'}  "
            f"RELRO={mitigations.get('relro', 'unknown')}  "
            f"Fortify={'yes' if mitigations.get('fortify') else 'no'}")
        lines.append(f"Filter     : confidence > {min_conf}")
        lines.append(f"Showing    : {len(top)} of {len(all_findings)} qualifying findings (by severity)")
        lines.append(f"Suppressed : {stats.get('suppressed_findings', 0)} finding(s) filtered by profile")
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
            if threat.get('overlay_size'):
                lines.append(f"Overlay  : {threat['overlay_size']} bytes "
                             f"({threat.get('overlay_kind', 'unknown')})")
            _au = threat.get('authenticode') or {}
            if _au.get('present'):
                from . import authenticode as _a
                lines.append("Signature: " + _a.summary_line(_au) + " [chain/signature not validated]")
            from . import dotnet_embedded as _de
            lines.extend(_de.render_lines(analysis_results.get('dotnet_embedded')))
            if threat.get('crypto_detected'):
                lines.append("Crypto   : " + ", ".join(
                    c['algo'] for c in threat['crypto_detected']))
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
                    if pb.get('capped_reason'):
                        lines.append(f"      note: confidence {pb['capped_reason']} (weak evidence for a family label)")
            iocs = threat.get('iocs', {}) or {}
            for label, key in (('URLs', 'urls'), ('IPs', 'ips'),
                               ('Domains', 'domains'), ('Mutexes', 'mutexes')):
                items = iocs.get(key) or []
                if items:
                    lines.append(f"{label:9s}: {len(items)}")
                    for it in items[:5]:
                        lines.append(f"  - {it['value']}")
            if threat.get('persistence_indicators'):
                lines.append("Persistence:")
                for p in threat['persistence_indicators'][:5]:
                    lines.append(f"  - {p['indicator']} ({p['mitre']}, {p['confidence']})")
            if threat.get('anti_debug_indicators'):
                lines.append("Anti-debug/VM:")
                for a in threat['anti_debug_indicators'][:5]:
                    lines.append(f"  - {a['indicator']} ({a['mitre']}, {a['confidence']})")
            if threat.get('injection_indicators'):
                lines.append("Injection:")
                for i in threat['injection_indicators'][:5]:
                    lines.append(f"  - {i['api']} ({i['mitre']}, {i['confidence']})")
            if threat.get('shellcode_indicators'):
                lines.append("Shellcode:")
                for s in threat['shellcode_indicators'][:5]:
                    lines.append(
                        f"  - {s.get('pattern', '?')} at {s.get('addr', '?')} "
                        f"({s.get('section', '?')}, entropy {s.get('entropy', 0)}, "
                        f"{s.get('confidence', '?')})")
            lines.append("")
        # ---- attack chain ----
        chain = analysis_results.get('attack_chain') or {}
        if chain and chain.get('phases'):
            lines.append("=" * 80)
            lines.append("ATTACK CHAIN (kill-chain narrative)")
            lines.append("=" * 80)
            lines.append(f"Coverage: {chain.get('coverage', 0)} phase(s)")
            lines.append(f"Flow    : {chain.get('summary', '')}")
            lines.append("")
            for phase in chain['phases']:
                lines.append(f"[{phase['label']}]")
                for step in phase['steps'][:6]:
                    conf = step.get('confidence', '?')
                    lines.append(f"  - {step['detail']}  ({conf})")
                if len(phase['steps']) > 6:
                    lines.append(f"  ... (+{len(phase['steps']) - 6} more)")
                lines.append("")
        # ---- START HERE — FUNCTIONS BY INTEREST ----
        try:
            from .ranking import compute_interest_scores
            ranked = compute_interest_scores(analysis_results, self)
        except Exception as e:
            logger.debug(f"ranking failed: {e}")
            ranked = []
        if ranked:
            lines.append("=" * 80)
            lines.append("START HERE — FUNCTIONS BY INTEREST")
            lines.append("-" * 80)
            lines.append("  (malware artifacts > behavioral strings > suspicious")
            lines.append("   APIs > entry proximity > complexity)")
            lines.append("")
            for i, item in enumerate(ranked[:10], 1):
                lines.append(
                    f"  {i:2d}. [{item['score']:5.1f}]  "
                    f"{item['function']}  @ {item['address']}")
                for reason in item['reasons'][:3]:
                    lines.append(f"       - {reason}")
            lines.append("")

        suppressed_groups = self._group_suppressed()
        if suppressed_groups:
            lines.append("=" * 80)
            lines.append("SUPPRESSED FINDINGS (profile-based filtering)")
            lines.append("=" * 80)
            for sg in sorted(suppressed_groups, key=lambda x: -x['count']):
                lines.append(
                    f"  [{sg['category']:12s}] ×{sg['count']:3d}  {sg['reason']}")
                for ex in sg['examples'][:3]:
                    lines.append(
                        f"      {ex['function']}:{ex['line']}  {ex['snippet']}")
                if sg['count'] > len(sg['examples']):
                    lines.append(f"      ... and {sg['count'] - len(sg['examples'])} more")
            lines.append("")
        if decrypted:
            lines.append("=" * 80)
            lines.append("DECRYPTED STRINGS")
            lines.append("-" * 80)
            for ds in decrypted[:20]:
                lines.append(
                    f"  [{ds.get('method', '?')}] {ds.get('encrypted_addr', '?')} "
                    f"-> {ds.get('decrypted', '')!r}")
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
                if s.get('referenced_by'):
                    lines.append(f"            refs: {', '.join(s['referenced_by'])}")
                path_info = s.get('path_to_entry')
                if path_info:
                    dist = path_info.get('distance', 0)
                    path_list = path_info.get('path') or []
                    if 0 < len(path_list) <= 5:
                        path_str = ' -> '.join(path_list)
                    elif len(path_list) > 5:
                        path_str = ' -> '.join(path_list[:3]) + ' -> ... -> ' + path_list[-1]
                    else:
                        path_str = '?'
                    lines.append(
                        f"            path: {path_str} ({dist} hops from entry)")
                else:
                    suffix = self._path_status_suffix(s, analysis_results)
                    if suffix:
                        lines.append(f"            path: {suffix}")
            if len(strings) > 15:
                lines.append(f"  ... (+{len(strings) - 15} more)")
            lines.append("")
        if top:
            lines.append("INDEX:")
            for idx, v in enumerate(top, 1):
                fr = func_by_name.get(v.function_name)
                reach_mark = "" if (fr is None or fr.reachable) else " [UNREACHABLE]"
                vtype = v.type.value if isinstance(v.type, Enum) else str(v.type)
                lines.append(
                    f"  [{idx:02d}] SEV {v.severity:4.1f}  CONF {v.confidence:.2f}  "
                    f"{vtype}  —  {v.function_name}{reach_mark}")
            lines.append("")
            lines.append("=" * 80)
            lines.append("")
        shown_functions = set()
        for idx, v in enumerate(top, 1):
            func = func_by_name.get(v.function_name)
            vtype = v.type.value if isinstance(v.type, Enum) else str(v.type)
            lines.append(f"[{idx}] {vtype}")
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
        if path is not None:
            resume_path = Path(path)
        else:
            resume_path = self.output_dir / filename
        resume_path.parent.mkdir(parents=True, exist_ok=True)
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
        profile = analysis_results.get('profile', {})
        stats = analysis_results.get('statistics', {})
        threat = analysis_results.get('threat_analysis') or {}
        
        r.append("BINARY PROFILE:")
        r.append(f"  Name        : {bi.get('name', '?')}")
        r.append(f"  Path        : {bi.get('path', '?')}")
        r.append(f"  Language    : {profile.get('language', '?')} "
                 f"({profile.get('confidence', '?')} confidence)")
        if profile.get('architecture'):
            r.append(
                f"  Architecture: {profile['architecture']} "
                f"({profile.get('architecture_source', 'unknown source')}; "
                f"{profile.get('architecture_confidence', 'unknown')} confidence)")
        architecture_conflict = profile.get('architecture_conflict')
        if architecture_conflict:
            r.append(
                f"  ⚠ Arch conflict: Radare2={architecture_conflict.get('radare2', '?')}, "
                f"PE={architecture_conflict.get('pe', '?')}; "
                f"using {architecture_conflict.get('selected', '?')}")
        r.append(f"  Framework   : {profile.get('framework') or '—'}")
        if profile.get('indicators'):
            r.append(f"  Indicators  : {', '.join(profile['indicators'])}")
        m = analysis_results.get('mitigations') or self.mitigations or {}
        r.append(f"  Mitigations : PIE={m.get('pie')}  NX={m.get('nx')}  "
                 f"Canary={m.get('canary')}  RELRO={m.get('relro')}  "
                 f"Fortify={m.get('fortify')}")
        r.append("")
        
        # ---- TOOLCHAIN FINGERPRINT ----
        re_ctx = analysis_results.get('re_context') or {}
        tc = re_ctx.get('toolchain') or {}
        if tc:
            r.append("TOOLCHAIN FINGERPRINT:")
            r.append(f"  Compiler     : {tc.get('compiler', '?')}")
            r.append(f"  Arch/Magic   : {tc.get('arch', '?')} / {tc.get('magic', '?')}")
            r.append(f"  Subsystem    : {tc.get('subsystem', '?')}")
            r.append(f"  Is DLL       : {tc.get('is_dll', False)}")
            r.append(f"  Compiled at  : {tc.get('compiled_at', 'unknown')}")
            if tc.get('compiled_at_note'):
                r.append(f"  Note         : {tc['compiled_at_note']}")
            if tc.get('truncated'):
                r.append(f"  ⚠ TRUNCATED : sections claim "
                         f"{tc.get('truncated_bytes', 0):,} bytes more "
                         f"than file contains")
            if tc.get('rich_present'):
                r.append(f"  Rich header  : present (xor key {tc.get('rich_xor_key', '?')})")
            if tc.get('pdb_path'):
                r.append(f"  PDB path     : {tc['pdb_path']}")
            r.append(f"  Imports/Exports : {tc.get('imports_count', 0)} / {tc.get('exports_count', 0)}")
            r.append("")
        identity = re_ctx.get('program_identity') or {}
        if identity:
            r.append("PROGRAM IDENTITY (static evidence):")
            r.append(
                f"  Kind         : {identity.get('kind', '?')} "
                f"({identity.get('kind_confidence', 'unknown')} confidence)")
            if identity.get('kind_evidence'):
                r.append(
                    f"  Type evidence: "
                    f"{'; '.join(identity['kind_evidence'][:3])}")
            version_info = identity.get('version_info') or {}
            if version_info:
                r.append("  PE version metadata:")
                for field, label in (
                        ('product_name', 'Product'),
                        ('file_description', 'Description'),
                        ('company_name', 'Company'),
                        ('file_version', 'File version'),
                        ('product_version', 'Product version'),
                        ('original_filename', 'Original filename')):
                    if version_info.get(field):
                        r.append(f"    {label:18s}: {version_info[field]}")
            if identity.get('role_hints'):
                r.append("  Behavior hints (not proof of execution):")
                for hint in identity['role_hints'][:8]:
                    r.append(
                        f"    - {hint.get('name', '?')}: "
                        f"{', '.join(hint.get('evidence') or [])}")
            if identity.get('capability_evidence'):
                r.append("  Imported capability evidence:")
                for family, apis in sorted(
                        identity['capability_evidence'].items()):
                    r.append(
                        f"    - {family}: {', '.join(apis[:8])}"
                        + (f" (+{len(apis) - 8})" if len(apis) > 8 else ""))
            if identity.get('embedded_payloads'):
                r.append(
                    f"  Embedded PE/ELF/ZIP resources: "
                    f"{len(identity['embedded_payloads'])}")
            r.append("")
        # ---- ENTRY POINTS ----
        eps = re_ctx.get('entrypoints') or []
        if eps:
            r.append("ENTRY POINTS:")
            for ep in eps[:15]:
                r.append(
                    f"  [{ep.get('kind', '?'):10s}] "
                    f"{ep.get('addr', '?'):>12s}  {ep.get('name', '?')} "
                    f"(confidence {ep.get('confidence', 0):.2f}; "
                    f"{', '.join(item.get('source', '?') for item in ep.get('evidence', [])[:2])})")
            if len(eps) > 15:
                r.append(f"  ... (+{len(eps) - 15} more)")
            r.append("")
        quality = analysis_results.get('analysis_quality') or {}
        if quality:
            f_quality = quality.get('functions') or {}
            graph_quality = quality.get('call_graph') or {}
            reachability = quality.get('reachability') or {}
            r.append("ANALYSIS COVERAGE (not a completeness guarantee):")
            r.append(
                f"  Functions    : {f_quality.get('analyzed', 0)}/"
                f"{f_quality.get('discovered', 0)} analyzed; "
                f"{f_quality.get('omitted_by_limit', 0)} omitted by cap "
                f"({f_quality.get('limit', '?')})")
            r.append(
                f"  Call graph   : {graph_quality.get('edge_count', 0)} "
                f"unique edges "
                f"({graph_quality.get('primary_edge_count', 0)} primary + "
                f"{graph_quality.get('decompiled_only_edge_count', 0)} "
                "decompiled-only); "
                f"endpoint coverage "
                f"{graph_quality.get('selected_function_endpoint_coverage', 0):.1%}")
            for source, count in (graph_quality.get('edge_sources') or {}).items():
                r.append(f"    - {source}: {count} edges")
            build_info = graph_quality.get('build_info') or {}
            if build_info.get('strategies_attempted'):
                r.append(
                    f"  Graph method : "
                    f"{', '.join(build_info['strategies_attempted'])}")
            fallback_limits = build_info.get('fallback_limits') or {}
            if fallback_limits:
                r.append(
                    "  Graph limits : "
                    + ", ".join(
                        f"{name} examined "
                        f"{build_info.get(name + '_functions_examined', 0)}/"
                        f"{limit}"
                        for name, limit in fallback_limits.items()
                    ))
                saturated = [name for name, limit in fallback_limits.items()
                             if limit and build_info.get(name + '_functions_examined', 0) >= limit]
                if saturated:
                    r.append(
                        f"  !! Limit reached ({', '.join(saturated)}): the call graph is incomplete, so "
                        f"reachability and 'not reachable' labels may be wrong (raise the limits or "
                        f"check the radare2 backend)")
            if reachability.get('indirect_edges') or reachability.get('indirect_data_roots'):
                r.append(
                    f"  Indirect refs: {reachability.get('indirect_edges', 0)} address-taken call edge(s) and "
                    f"{reachability.get('indirect_data_roots', 0)} data-pointer root(s) added to reachability "
                    f"(callbacks, window procedures, tables; low confidence)")
            r.append(
                f"  Reachability : {reachability.get('method', 'unknown')}"
                + (f" (fallback: {reachability['fallback_reason']})"
                   if reachability.get('fallback_reason') else ""))
            resolution = quality.get('entrypoint_resolution') or {}
            if resolution:
                target_status = (
                    'recognized symbol'
                    if resolution.get('target_identified')
                    else 'heuristic, unconfirmed'
                )
                confidence = resolution.get('confidence', 0)
                confidence_label = (
                    'LOW' if confidence < 0.5
                    else 'moderate' if confidence < 0.75
                    else 'high'
                )
                r.append(
                    f"  App entry    : method={resolution.get('method', 'unknown')}; "
                    f"confidence={confidence:.2f} ({confidence_label}); "
                    f"target={target_status}; graph path="
                    f"{'found' if resolution.get('chain_complete') else 'not found'}")
            if graph_quality.get('edge_evidence_omitted'):
                r.append(
                    f"  Edge details : {graph_quality['edge_evidence_omitted']} "
                    "additional edge evidence entries omitted from report data")
            r.append("")
        from . import dotnet_embedded as _de
        _el = _de.render_lines(analysis_results.get('dotnet_embedded'))
        managed = analysis_results.get('managed_analysis') or {}
        if managed:
            r.append("MANAGED .NET ANALYSIS:")
            r.extend("  " + x for x in _el)
            if managed.get('error'):
                r.append(f"  Metadata parser error: {managed['error']}")
                r.append("  Native entry stub only; managed methods were not analyzed.")
            else:
                r.append(
                    f"  CLR version : {managed.get('runtime_version', '?')}")
                r.append(
                    f"  Methods     : {managed.get('analyzed_method_count', 0)} "
                    f"of {managed.get('method_count', 0)}")
                r.append(
                    f"  CIL bodies  : {managed.get('decoded_method_bodies', 0)} "
                    f"decoded / {managed.get('methods_with_body', 0)} with body")
                if managed.get('method_body_errors'):
                    r.append(
                        f"  Parse errors: {managed['method_body_errors']} method(s)")
                if managed.get('instruction_output_truncations'):
                    r.append(
                        f"  CIL output  : truncated in "
                        f"{managed['instruction_output_truncations']} method(s)")
                if managed.get('truncated'):
                    r.append("  Warning     : method enumeration was capped")
                entry = managed.get('entrypoint') or {}
                if entry:
                    r.append(
                        f"  CLR entry   : {entry.get('name', '?')} "
                        f"@ {entry.get('addr', '?')} "
                        f"(token {entry.get('metadata_token', '?')})")
                elif managed.get('entrypoint_kind') == 'missing_or_invalid':
                    r.append(
                        "  CLR entry   : none (library or invalid entry token); "
                        "all methods treated as roots")
            r.append("")
        # ---- RESOURCES ----
        resources = re_ctx.get('resources') or []
        if resources:
            r.append(f"RESOURCES ({len(resources)} total):")
            suspicious_res = [r_ for r_ in resources
                              if r_.get('magic') in ('PE_EXECUTABLE', 'ELF_EXECUTABLE', 'ZIP')]
            for res in resources[:20]:
                magic = res.get('magic', '?')
                marker = ' ⚠ ' if magic in ('PE_EXECUTABLE', 'ELF_EXECUTABLE') else '   '
                path = '/'.join(str(p) for p in res.get('path', []))
                r.append(f" {marker}[{res.get('type', '?'):12s}] "
                         f"size={res.get('size', 0):>10d}  {path}")
                if magic not in ('unknown', 'empty'):
                    r.append(f"             magic={magic}  offset={hex(res.get('offset', 0))}")
            if len(resources) > 20:
                r.append(f"  ... (+{len(resources) - 20} more)")
            if suspicious_res:
                r.append(f"  ⚠ {len(suspicious_res)} resource(s) contain embedded executables/zips")
            r.append("")
        # ---- HASHES ----
        hashes = re_ctx.get('hashes') or {}
        if hashes:
            r.append("HASHES:")
            if hashes.get('sha256'):
                r.append(f"  SHA256    : {hashes['sha256']}")
            if hashes.get('imphash'):
                r.append(f"  IMPHASH   : {hashes['imphash']}")
            if hashes.get('ssdeep'):
                r.append(f"  SSDEEP    : {hashes['ssdeep']}")
            if hashes.get('section_hashes'):
                r.append("  Sections  :")
                for sh in hashes['section_hashes'][:15]:
                    md5 = sh.get('md5') or '—'
                    marker = ' ⚠' if sh.get('truncated') else ''
                    r.append(f"    {sh.get('name', '?'):10s}  "
                             f"size={sh.get('size', 0):>8d}  md5={md5}{marker}")
            r.append("")
        r.append("EXECUTIVE SUMMARY:")
        if threat:
            r.append(f"  Verdict     : {threat.get('verdict', '?')} "
                     f"(score {threat.get('score', 0):.1f}/100)")
            if threat.get('playbook_matches'):
                top_pb = threat['playbook_matches'][0]
                r.append(f"  Likely class: {top_pb.get('category', '?')} "
                         f"({top_pb.get('confidence', 0):.2f})")
            if threat.get('reasons'):
                r.append("  Top signals :")
                for rr in threat['reasons'][:3]:
                    r.append(f"    - {rr}")
        r.append(f"  Vulns       : {stats.get('total_vulnerabilities', 0)} "
                 f"(suppressed: {stats.get('suppressed_findings', 0)})")
        r.append(f"  Functions   : {stats.get('total_functions', 0)} analyzed")
        r.append(f"  Time        : {stats.get('analysis_time_seconds', 0):.2f}s")
        r.append("")
        # ---- attack chain  ----
        chain = analysis_results.get('attack_chain') or {}
        if chain and chain.get('phases'):
            r.append("ATTACK CHAIN (kill-chain narrative):")
            r.append("-" * 60)
            r.append(f"  Coverage: {chain.get('coverage', 0)} phase(s)")
            r.append(f"  Flow    : {chain.get('summary', '')}")
            r.append("")
            for phase in chain['phases']:
                r.append(f"  [{phase['label']}]")
                for step in phase['steps'][:6]:
                    conf = step.get('confidence', '?')
                    r.append(f"    - {step['detail']}  ({conf})")
                if len(phase['steps']) > 6:
                    r.append(f"    ... (+{len(phase['steps']) - 6} more)")
                r.append("")
        # ---- WHY THIS VERDICT? ----
        r.append("WHY THIS VERDICT?")
        r.append("-" * 60)
        lang = profile.get('language', '?')
        fw = profile.get('framework') or ''
        if fw == 'dotnet_serial_io':
            r.append(f"  Profile     : dotnet_serial_io → SERIAL_IO/FILE_IO benign")
        elif lang == 'dotnet':
            r.append(f"  Profile     : {lang} → FILE_IO/SERIAL_IO/CONSOLE_IO suppressed")
        elif fw in INSTALLER_FRAMEWORKS:
            r.append(f"  Profile     : {fw} → installer signals zeroed")
        elif fw:
            r.append(f"  Profile     : {lang} ({fw})")
        else:
            r.append(f"  Profile     : {lang}")
        suppressed_groups = self._group_suppressed()
        if suppressed_groups:
            parts = [f"{sg['category']}×{sg['count']}"
                     for sg in suppressed_groups[:4]]
            r.append(f"  Suppressed  : {stats.get('suppressed_findings', 0)} "
                     f"({', '.join(parts)})")
        if threat:
            reasons = threat.get('reasons') or []
            if reasons:
                r.append("  Signals in  :")
                for rr in reasons[:6]:
                    r.append(f"    • {rr}")
            if threat.get('playbook_matches'):
                top_pb = threat['playbook_matches'][0]
                r.append(f"  Playbook    : {top_pb.get('category', '?')} "
                         f"({top_pb.get('confidence', 0):.2f})")
            r.append(f"   Verdict   : {threat.get('verdict', '?')} "
                     f"({threat.get('score', 0):.1f}/100, "
                     f"evidence_support={threat.get('evidence_support', 0)})")
        r.append("  (Full reasoning: run with --explain)")
        r.append("")
        # ---- Functions by interest ----
        from .ranking import compute_interest_scores
        try:
            ranked = compute_interest_scores(analysis_results, self)
        except Exception as e:
            logger.debug(f"ranking failed: {e}")
            ranked = []
        if ranked:
            r.append("START HERE — FUNCTIONS BY INTEREST")
            r.append("-" * 60)
            r.append("  (ordered by malware artifacts > behavioral strings >")
            r.append("   suspicious API usage > entry proximity > complexity)")
            r.append("")
            for i, item in enumerate(ranked[:15], 1):
                r.append(f"  {i:2d}. [{item['score']:5.1f}]  "
                         f"{item['function']}  @ {item['address']}")
                for reason in item['reasons'][:3]:
                    r.append(f"       - {reason}")
            r.append("")

        suppressed_groups = self._group_suppressed()
        if suppressed_groups:
            r.append("SUPPRESSED FINDINGS (profile-based):")
            r.append("-" * 60)
            for sg in sorted(suppressed_groups, key=lambda x: -x['count']):
                r.append(
                    f"  [{sg['category']:12s}] ×{sg['count']:3d}  {sg['reason']}")
                for ex in sg['examples'][:3]:
                    r.append(f"      {ex['function']}:{ex['line']}  {ex['snippet']}")
                if sg['count'] > len(sg['examples']):
                    r.append(f"      ... and {sg['count'] - len(sg['examples'])} more")
            r.append("")
        if threat:
            r.append("THREAT CLASSIFICATION:")
            r.append(f"  Verdict: {threat.get('verdict', '?')} "
                     f"(score {threat.get('score', 0):.1f}/100)")
            r.append(f"  Packed: {threat.get('is_packed')} "
                     f"({threat.get('packer_name') or 'n/a'})")
            if threat.get('overlay_size'):
                r.append(f"  Overlay: {threat['overlay_size']} bytes "
                         f"({threat.get('overlay_kind', 'unknown')})")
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
        funcs = analysis_results.get('functions', [])
        vuln_funcs = [
            f for f in funcs
            if any(not v.suppressed_by for v in f.vulnerabilities)
        ]
        from .embedded import render_text as _emb_section
        r.extend(_emb_section(analysis_results))
        from .vulnreport import render_text as _vuln_section
        r.extend(_vuln_section(analysis_results))
        if vuln_funcs:
            r.append("FUNCTIONS WITH VULNERABILITIES:")
            r.append("-" * 60)
            vuln_funcs.sort(
                key=lambda f: max((v.severity for v in f.vulnerabilities
                                   if not v.suppressed_by), default=0),
                reverse=True)
            for i, f in enumerate(vuln_funcs, 1):
                live_vulns = [v for v in f.vulnerabilities if not v.suppressed_by]
                r.append(f"{i}. {f.name} @ {f.address}  "
                         f"(CC={f.complexity}, BB={f.basic_blocks}, "
                         f"reachable={'yes' if f.reachable else 'NO'})")
                r.append(f"   Decompiler: {f.decompiler_used}")
                for j, v in enumerate(
                        sorted(live_vulns, key=lambda v: v.severity, reverse=True), 1):
                    vtype = v.type.value if isinstance(v.type, Enum) else str(v.type)
                    r.append(f"   {j}. [{v.severity:.1f}] {vtype} "
                             f"(conf {v.confidence:.2f})")
                    r.append(f"      Line {v.line_number}: {v.line_content}")
                    if v.taint_flow:
                        r.append(f"      Flow: {v.taint_flow}")
                    if v.context_notes:
                        r.append(f"      Notes: {'; '.join(v.context_notes)}")
                    if getattr(v, 'dynamic_status', None):
                        ev = (v.dynamic_evidence or [''])[0]
                        r.append(f"      Dynamic: {v.dynamic_status} [{v.triage}]"
                                 + (f" - {ev}" if ev else ""))
                r.append("")
        else:
            r.append("No vulnerabilities found.")
            r.append("")
        strings = analysis_results.get('interesting_strings', [])
        if strings:
            seen_str: Set[Tuple[str, str]] = set()
            unique: List[Dict] = []
            for s in strings:
                key = (s.get('kind', ''), s.get('string', ''))
                if key in seen_str:
                    continue
                seen_str.add(key)
                unique.append(s)
            r.append("INTERESTING STRINGS:")
            r.append("-" * 60)
            for s in unique[:30]:
                r.append(f"  [{s['kind']:8s}] {s['vaddr']}  {s['string'][:80]}")
                if s.get('referenced_by'):
                    r.append(f"            refs: {', '.join(s['referenced_by'])}")
                path_info = s.get('path_to_entry')
                if path_info:
                    dist = path_info.get('distance', 0)
                    path_list = path_info.get('path') or []
                    if 0 < len(path_list) <= 5:
                        path_str = ' -> '.join(path_list)
                    elif len(path_list) > 5:
                        path_str = ' -> '.join(path_list[:3]) + ' -> ... -> ' + path_list[-1]
                    else:
                        path_str = '?'
                    r.append(f"            path: {path_str} ({dist} hops from entry)")
                else:
                    suffix = self._path_status_suffix(s, analysis_results)
                    if suffix:
                        r.append(f"            path: {suffix}")
            if len(unique) < len(strings):
                r.append(f"  ... ({len(strings) - len(unique)} duplicate(s) omitted)")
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
    def save_analysis_results(self, analysis_results, format='json',
                              path: Optional[Path] = None):
        if path is None:
            ts = time.strftime('%Y%m%d_%H%M%S')
            ext = 'json' if format == 'json' else 'txt'
            fp = self.output_dir / f"analysis_{ts}.{ext}"
        else:
            fp = Path(path)
        fp.parent.mkdir(parents=True, exist_ok=True)
        if format == 'json':
            with open(fp, 'w', encoding='utf-8') as f:
                json.dump(analysis_results, f, ensure_ascii=False, indent=2,
                          default=self._json_default)
            return str(fp)
        else:
            with open(fp, 'w', encoding='utf-8') as f:
                f.write(self.generate_detailed_report(analysis_results))
            return str(fp)

