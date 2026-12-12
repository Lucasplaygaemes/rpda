"""Regras de vulnerabilidade, regras externas (YAML/JSON) e playbooks."""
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
class RulesMixin:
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
            'password': {'pattern': r'(?i)(?<![A-Za-z0-9_])password\s*=\s*["\'][^"\']{3,}["\']',
                         'type': VulnerabilityType.HARD_CREDENTIALS,
                         'description': 'Hardcoded credential',
                         'remediation': 'Use environment variables'},
            'passwd': {'pattern': r'(?i)(?<![A-Za-z0-9_])passwd\s*=\s*["\'][^"\']{3,}["\']',
                       'type': VulnerabilityType.HARD_CREDENTIALS,
                       'description': 'Hardcoded credential',
                       'remediation': 'Use environment variables'},
            'admin': {'pattern': r'(?i)(?<![A-Za-z0-9_])admin\s*=\s*["\'][^"\']{3,}["\']',
                      'type': VulnerabilityType.HARD_CREDENTIALS,
                      'description': 'Hardcoded credential',
                      'remediation': 'Use environment variables'},
        }
    def _load_security_rules(self) -> Dict:
        return {
            'complexity_threshold': 10,
            'dangerous_calls': list(DANGEROUS_CALLS_GENERIC),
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
                'strnlen', 'snprintf', 'vsnprintf',
                'strncpy', 'strlcpy', 'strlcat', 'strncat', 'memcpy_s',
                'memset_s', 'strcpy_s', 'sprintf_s',
            ],
        }
    def _extract_signals_from_threat(self, threat: Dict,
                                     profile: Optional[Dict] = None) -> Set[str]:
        signals: Set[str] = set()
        def _has_strong(items: List[Dict]) -> bool:
            for it in items:
                if it.get('confidence') in ('high', 'medium'):
                    return True
                if (it.get('reachable_refs') or it.get('called_in')
                        or it.get('reachable_calls')):
                    return True
            return False
        if threat.get('persistence_indicators') and _has_strong(threat['persistence_indicators']):
            signals.add('persistence')
        if threat.get('anti_debug_indicators') and _has_strong(threat['anti_debug_indicators']):
            signals.add('anti_debug')
        if threat.get('injection_indicators') and _has_strong(threat['injection_indicators']):
            signals.add('injection')
        if threat.get('credential_access_indicators') and _has_strong(
                threat['credential_access_indicators']):
            signals.add('credential_access')
        if threat.get('mining_indicators') and _has_strong(
                threat['mining_indicators']):
            signals.add('mining')
        shellcode = threat.get('shellcode_indicators') or []
        if shellcode and any(
                s.get('confidence') in ('high', 'medium') for s in shellcode):
            signals.add('shellcode')
        susp_strs = threat.get('suspicious_strings') or []
        if any(s.get('kind') == 'known_malware' for s in susp_strs):
            signals.add('known_malware')
        if any(s.get('kind') == 'antirecovery' for s in susp_strs):
            signals.add('antirecovery')
        if any(s.get('kind') == 'lateral' for s in susp_strs):
            signals.add('lateral')
        if any(s.get('kind') in ('shell', 'cmdline') for s in susp_strs):
            signals.add('shell_string')
        fw = (profile or {}).get('framework') or ''
        if threat.get('crypto_detected') and fw not in INSTALLER_FRAMEWORKS:
            signals.add('crypto')
        if threat.get('is_packed'):
            signals.add('packing')
        ov_size = threat.get('overlay_size', 0) or 0
        ov_kind = threat.get('overlay_kind', 'none') or 'none'
        if ov_kind in ('authenticode', 'inno_setup', 'nsis', 'zip', 'manifest', 'autoit'):
            signals.add('overlay_benign')
        elif ov_size > 0:
            signals.add('overlay')
        if threat.get('anomalous_sections'):
            signals.add('anomalous_sections')
        if threat.get('entrypoint_anomaly'):
            signals.add('entrypoint_anomaly')
        # Imports are stronger evidence than IOC strings: use the
        # re_context capability families when present.
        cap = threat.get('capability_evidence') or {}
        for fam, sig in (('NETWORK', 'network'), ('FILE_IO', 'file_io'),
                         ('REGISTRY', 'registry')):
            if cap.get(fam):
                signals.add(sig)
        iocs = threat.get('iocs', {}) or {}
        if iocs.get('urls') or iocs.get('ips') or iocs.get('domains'):
            signals.add('network')
        if iocs.get('registry_paths'):
            signals.add('registry')
        if iocs.get('file_paths'):
            signals.add('file_io')
        if iocs.get('mutexes'):
            signals.add('mutex')
        if profile:
            lang = profile.get('language') or ''
            fw = profile.get('framework') or ''
            if fw in INSTALLER_FRAMEWORKS:
                signals.add('profile_installer')
            if 'serial' in fw.lower():
                signals.add('serial_io')
            if lang == 'dotnet':
                signals.add('profile_dotnet')
            elif lang == 'go':
                signals.add('profile_go')
            elif lang == 'rust':
                signals.add('profile_rust')
        return signals
    def _match_playbooks(self, threat: Dict,
                         profile: Optional[Dict] = None) -> List[PlaybookMatch]:
        signals = self._extract_signals_from_threat(threat, profile=profile)
        matches: List[PlaybookMatch] = []
        for pb in self._playbooks:
            when_absent = pb.get('when_absent') or []
            if any(s in signals for s in when_absent):
                continue
            matched_required: List[str] = []
            if 'requires_all' in pb:
                ok, matched_required = self._eval_requires_all(
                    pb['requires_all'], signals)
                if not ok:
                    continue
                min_support = int(pb.get('min_support', 1))
                if len(matched_required) < min_support:
                    continue
            else:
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
            confidence_range = pb.get('confidence_range')
            if isinstance(confidence_range, (list, tuple)) and len(confidence_range) == 2:
                lo, hi = float(confidence_range[0]), float(confidence_range[1])
                confidence = round(max(lo, min(hi, confidence)), 2)
            capped_reason = None
            if not str(pb.get('name', '')).startswith('legit_'):
                confidence, capped_reason = self._cap_playbook_confidence(confidence, threat)
            matches.append(PlaybookMatch(
                name=pb.get('name', '?'),
                category=pb.get('category', 'Unknown'),
                description=pb.get('description', ''),
                confidence=confidence,
                matched_signals=matched_required + boost_names,
                capped_reason=capped_reason,
            ))
        matches.sort(key=lambda m: m.confidence, reverse=True)
        return matches
    @staticmethod
    def _cap_playbook_confidence(confidence: float, threat: Dict) -> Tuple[float, Optional[str]]:
        """A malware-family label must not claim more confidence than the verdict behind it.

        Cap by static score and by evidence_support (independent hard-evidence categories)."""
        try:
            score = float(threat.get('score', 0) or 0)
            support = int(threat.get('evidence_support', 0) or 0)
        except (TypeError, ValueError):
            return confidence, None
        cap, why = 0.95, []
        if support < 2:
            cap = min(cap, 0.60); why.append(f"evidence_support={support}")
        if score < 40:
            cap = min(cap, 0.65); why.append(f"score {score:.0f}<40")
        if score < 21:
            cap = min(cap, 0.50); why.append(f"score {score:.0f}<21")
        if confidence > cap:
            return round(cap, 2), "limited by " + ", ".join(dict.fromkeys(why))
        return confidence, None
    def _eval_requires_all(self, req, signals: Set[str]) -> Tuple[bool, List[str]]:
        matched: List[str] = []
        if not isinstance(req, list):
            return True, matched
        for cond in req:
            if isinstance(cond, str):
                if cond not in signals:
                    return False, matched
                matched.append(cond)
            elif isinstance(cond, dict):
                if 'any_of' in cond:
                    hit = [s for s in cond['any_of'] if s in signals]
                    if not hit:
                        return False, matched
                    matched.extend(hit)
                elif 'all_of' in cond:
                    ok, sub = self._eval_requires_all(cond['all_of'], signals)
                    if not ok:
                        return False, matched
                    matched.extend(sub)
                else:
                    return False, matched
            else:
                return False, matched
        return True, matched

