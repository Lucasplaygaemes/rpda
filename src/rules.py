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
                'strlen', 'strnlen', 'sizeof', 'snprintf', 'vsnprintf',
                'strncpy', 'strlcpy', 'strlcat', 'strncat', 'memcpy_s',
                'memset_s', 'strcpy_s', 'sprintf_s',
            ],
        }
    # ------------------------------------------------------------------
    # Signals derivation (profile-aware)
    # ------------------------------------------------------------------
    def _extract_signals_from_threat(self, threat: Dict,
                                     profile: Optional[Dict] = None) -> Set[str]:
        """Convert threat report dict into a flat set of present signals.
        A signal only counts if at least one indicator is 'high'/'medium' OR
        has an XRef — otherwise low-confidence framework strings activate
        playbooks with zero real evidence.
        """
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
        shellcode = threat.get('shellcode_indicators') or []
        if shellcode and any(
                s.get('confidence') in ('high', 'medium') for s in shellcode):
            signals.add('shellcode')
        # Crypto only counts as a signal when NOT an installer (installers use
        # SHA256/MD5 for integrity checks; those IVs are not malware signals).
        fw = (profile or {}).get('framework') or ''
        if threat.get('crypto_detected') and fw not in INSTALLER_FRAMEWORKS:
            signals.add('crypto')
        if threat.get('is_packed'):
            signals.add('packing')
        ov_size = threat.get('overlay_size', 0) or 0
        ov_kind = threat.get('overlay_kind', 'none') or 'none'
        if ov_kind in ('authenticode', 'inno_setup', 'nsis', 'zip', 'manifest'):
            signals.add('overlay_benign')
        elif ov_size > 0:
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
        # Profile-derived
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
    # ------------------------------------------------------------------
    # Playbook matching
    # ------------------------------------------------------------------
    def _match_playbooks(self, threat: Dict,
                         profile: Optional[Dict] = None) -> List[PlaybookMatch]:
        """Match playbooks against threat signals.
        Supports BOTH schemas:
          - legacy: `requires_any` (list) + `min_signals` (int)
          - new:    `requires_all` (list of {any_of}/{all_of}) + `min_support`
                    + optional `when_absent` (list) + `confidence_range` (pair)
        """
        signals = self._extract_signals_from_threat(threat, profile=profile)
        matches: List[PlaybookMatch] = []
        for pb in self._playbooks:
            # Negative condition: any forbidden signal present -> skip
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
            # Base confidence
            base = min(0.55 + 0.15 * len(matched_required), 0.85)
            # Boosts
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
            # Optional range from playbook (informational; we still pick a
            # concrete value for `confidence` to keep compat).
            confidence_range = pb.get('confidence_range')
            if isinstance(confidence_range, (list, tuple)) and len(confidence_range) == 2:
                lo, hi = float(confidence_range[0]), float(confidence_range[1])
                confidence = round(max(lo, min(hi, confidence)), 2)
            matches.append(PlaybookMatch(
                name=pb.get('name', '?'),
                category=pb.get('category', 'Unknown'),
                description=pb.get('description', ''),
                confidence=confidence,
                matched_signals=matched_required + boost_names,
            ))
        matches.sort(key=lambda m: m.confidence, reverse=True)
        return matches
    def _eval_requires_all(self, req, signals: Set[str]) -> Tuple[bool, List[str]]:
        """Evaluate a `requires_all` list. Returns (all_satisfied, matched_signals).
        Each condition can be:
          - a string              → that signal must be present
          - {"any_of": [s1, s2]}  → at least one must be present
          - {"all_of": [...]}     → recursive
        """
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

