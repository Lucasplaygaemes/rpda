"""Main class ReverseEngineerAnalyzer: composes the mixins and orchestrates the pipeline."""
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
from .signatures import SignatureDB
from .radare import RadareMixin
from .rules import RulesMixin
from .vulnerabilities import VulnerabilityMixin
from .threat import ThreatMixin
from .decrypt import DecryptMixin
from .reporting import ReportMixin
from .re_context import ReContextMixin
from .storage import ReportStore
class ReverseEngineerAnalyzer(
        RadareMixin, RulesMixin, VulnerabilityMixin,
        ThreatMixin, DecryptMixin, ReportMixin, ReContextMixin):
    def __init__(self, binary_path: str, output_dir: str = "./analysis_output",
                 rules_dir: Optional[str] = None,
                 signatures_dir: Optional[str] = None):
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
        
        # Signature database (families + behavioral patterns)
        sig_dir = signatures_dir or getattr(self, '_signatures_dir', None) or 'signatures'
        self.signatures = SignatureDB(sig_dir)
        # Suppression bookkeeping
        self._suppressed_count: int = 0
        self._suppressed_log: List[Dict] = []
        self.rules_loaded = 0
        self._playbooks: List[Dict] = list(DEFAULT_PLAYBOOKS.get('playbooks', []))
        if rules_dir:
            self._load_external_rules(rules_dir)
            self._load_external_playbooks(rules_dir)
        self._decompiler_chain = self._detect_available_decompilers()
        logger.info(f"Decompiler chain detected: {self._decompiler_chain}")
        self.mitigations = self._get_mitigations()
        logger.info(f"Mitigations detected: {self.mitigations}")
        
        self.profile = self._detect_language_and_framework()
        logger.info(
            f"Profile: language={self.profile.get('language')}, "
            f"framework={self.profile.get('framework')}, "
            f"confidence={self.profile.get('confidence')}, "
            f"indicators={self.profile.get('indicators')}"
        )
        self._apply_profile_to_security_rules()
        self._layout_cache: Dict[str, Dict] = {}
        self._taint_map: Dict[str, Dict] = {}
        self._params_cache: Dict[str, List[str]] = {}
        self._decompiler_calls_cache: Dict[str, Dict[str, Set[str]]] = {}
        self._call_graph: Dict[str, Dict[str, Set[str]]] = {'forward': {}, 'reverse': {}}
        self._reachable: Set[str] = set()
        self._entry_nodes: Set[str] = set()
        self._pe_entry_addr: Optional[str] = None
        self._analysis_entry_addr: Optional[str] = None
        self._managed_entry_addr: Optional[str] = None
        self._managed_analysis: Dict = {}
        self._managed_methods_by_addr: Dict[str, Dict] = {}
        self._path_to_entry: Dict[str, Tuple[int, List[str]]] = {}
        logger.info(f"Initializing analysis for: {binary_path}")
        self.resume_min_confidence = 0.70
        self.resume_max_findings = 30
        self.resume_max_code_lines = 300
        self.enable_threat_classification = True
        self.enable_playbooks = True
        self.enable_auto_decrypt = True
        self.enable_attack_chain = True
        self.auto_decrypt_max = 20
        self._functions_cache: Optional[List[Dict]] = None
        self._closed: bool = False
        # Onda 17 — Delivery 1: entry chain (Eixo A) + timing + mode
        self._entry_chain: List[Dict] = []
        self._entry_chain_kind: str = 'unknown'
        self._session_start = time.time()
        self._analysis_start: Optional[float] = None
        self._analysis_end: Optional[float] = None
        self._tui_seconds: float = 0.0
        self._cached_sha: Optional[str] = None
        self.mode: str = 'auto'
    def _apply_profile_to_security_rules(self):
        lang = self.profile.get('language', 'c')
        lang_calls = DANGEROUS_CALLS_BY_LANG.get(lang, [])
        merged = sorted(set(DANGEROUS_CALLS_GENERIC) | set(lang_calls))
        self.security_rules['dangerous_calls'] = merged
        logger.debug(f"dangerous_calls for profile '{lang}': {merged}")
    def quit(self):
        if getattr(self, '_closed', False):
            return
        self._closed = True
        # Onda 17 — persist session timing per SHA
        try:
            from .annotations import AnnotationStore
            store = AnnotationStore()
            sha = self._cached_sha or self._compute_file_sha256()
            if sha:
                self._cached_sha = sha
                prev = store.get_session_meta(sha) or {}
                session = self.get_session_meta()
                session['cumulative_seconds'] = (
                    prev.get('cumulative_seconds', 0)
                    + session.get('total_seconds', 0))
                store.set_session_meta(sha, session)
        except Exception as e:
            logger.debug(f"Session meta save failed: {e}")
        try:
            if self.r2 is not None:
                try:
                    self.r2.quit()
                except Exception:
                    pass
                self.r2 = None
        except Exception:
            pass
    def get_session_meta(self) -> Dict:
        """Return current session timing info."""
        now = time.time()
        analysis_s = 0.0
        if self._analysis_start and self._analysis_end:
            analysis_s = self._analysis_end - self._analysis_start
        return {
            'analysis_seconds': round(analysis_s, 2),
            'tui_seconds': round(self._tui_seconds, 2),
            'total_seconds': round(now - self._session_start, 2),
            'last_used_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                          time.gmtime(now)),
            'mode': self.mode,
        }
    def record_tui_time(self, seconds: float):
        """Called by the TUI on exit to add TUI wall time to the session."""
        try:
            self._tui_seconds += max(0.0, float(seconds))
        except Exception:
            pass
    def reanalyze_for_mode(self, analysis_results: Dict,
                           mode: str = 'explore') -> Dict:
        """Re-run mode-dependent post-processing without re-analyzing functions."""
        self.mode = mode
        origin_mode = 'deep' if mode == 'analytic' else 'fast'
        chain_addrs = {
            self._normalize_addr(c.get('addr'))
            for c in self._entry_chain if c.get('addr')
        }
        for fa in analysis_results.get('functions', []):
            try:
                addr = self._normalize_addr(
                    getattr(fa, 'address', None) if hasattr(fa, 'address')
                    else None)
                hop = None
                if addr and self._path_to_entry.get(addr):
                    hop = self._path_to_entry[addr][0]
                call_count = (
                    len(self._call_graph.get('reverse', {}).get(addr, []))
                    if addr else 0)
                cls = self._classify_function_origin(
                    getattr(fa, 'name', '') or '',
                    getattr(fa, 'address', '') or '',
                    complexity=getattr(fa, 'complexity', 0) or 0,
                    is_entry_chain=bool(addr and addr in chain_addrs),
                    hop_from_entry=hop,
                    call_count=call_count,
                    mode=origin_mode)
                fa.origin = cls['origin']
                fa.origin_confidence = cls['confidence']
                fa.origin_evidence = cls['evidence']
                fa.framework_name = cls.get('framework_name')
            except Exception:
                pass
        analysis_results['mode'] = mode
        analysis_results['framework_summary'] = self._build_framework_summary(
            analysis_results.get('functions', []))
        return analysis_results
    def __del__(self):
        try:
            self.quit()
        except Exception:
            pass
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.quit()
        return False
    def run_full_analysis(self, mode: str = 'auto') -> Dict:
        logger.info("Starting full analysis...")
        start_time = time.time()
        self.mode = mode
        self._analysis_start = start_time
        try:
            binary_info = self._get_binary_info()
            functions = self._get_functions()
            if not functions:
                logger.warning("No functions found")
                return {'error': 'No functions found'}
            
            # --- RE context (toolchain, entrypoints, resources, hashes) ---
            logger.info("Gathering RE context...")
            try:
                re_context = self._gather_re_context()
                tc = re_context.get('toolchain', {})
                logger.info(
                    f"RE context: compiler={tc.get('compiler', '?')}, "
                    f"arch={tc.get('arch', '?')}, "
                    f"entrypoints={len(re_context.get('entrypoints', []))}, "
                    f"resources={len(re_context.get('resources', []))}"
                )
            except Exception as e:
                logger.warning(f"RE context gathering failed: {e}")
                re_context = {}
            self._call_graph = self._build_call_graph()
            n_edges = sum(len(v) for v in self._call_graph['forward'].values())
            logger.info(f"Call graph: {n_edges} edges")
            # Onda 17 — Eixo A: resolve WinMain / main / DllMain via CRT chain
            try:
                winmain = self._resolve_winmain()
                self._entry_chain = winmain.get('chain', []) or []
                self._entry_chain_kind = winmain.get('kind', 'unknown')
                if winmain.get('winmain_addr'):
                    self._analysis_entry_addr = winmain['winmain_addr']
                    logger.info(
                        f"Entry chain: {self._entry_chain_kind} "
                        f"({len(self._entry_chain)} hops), "
                        f"app_entry @ {self._analysis_entry_addr}")
            except Exception as e:
                logger.warning(f"Entry chain resolution failed: {e}")
            self._reachable = self._compute_reachability(functions)
            logger.info(f"Reachable function addresses: {len(self._reachable)}")
            # BFS from entries — gives shortest path per function
            logger.info("Computing paths to entry points...")
            self._path_to_entry = self._compute_paths_to_entry()
            analysis_entry = (
                getattr(self, '_analysis_entry_addr', None)
                or getattr(self, '_pe_entry_addr', None)
                or 'fallback')
            logger.info(
                f"Path map: {len(self._path_to_entry)} function addresses reachable "
                f"from analysis entry ({analysis_entry})")
            functions = functions[:self.max_functions]
            logger.info(f"Analyzing {len(functions)} functions...")
            analyzed_functions = []
            for i, func in enumerate(functions):
                try:
                    if i % 10 == 0:
                        logger.info(f"[pass1] {i+1}/{len(functions)}: {func.get('name', '?')}")
                    fa = self._analyze_function(func)
                    # Onda 17 — Eixo F: classify function origin
                    try:
                        addr = self._normalize_addr(func.get('addr'))
                        chain_addrs = {
                            self._normalize_addr(c.get('addr'))
                            for c in self._entry_chain if c.get('addr')
                        }
                        is_chain = bool(addr and addr in chain_addrs)
                        hop = None
                        if addr and self._path_to_entry.get(addr):
                            hop = self._path_to_entry[addr][0]
                        call_count = (
                            len(self._call_graph.get('reverse', {}).get(addr, []))
                            if addr else 0)
                        origin_mode = 'deep' if mode == 'analytic' else 'fast'
                        cls = self._classify_function_origin(
                            fa.name, fa.address,
                            complexity=fa.complexity,
                            is_entry_chain=is_chain,
                            hop_from_entry=hop,
                            call_count=call_count,
                            mode=origin_mode)
                        fa.origin = cls['origin']
                        fa.origin_confidence = cls['confidence']
                        fa.origin_evidence = cls['evidence']
                        fa.framework_name = cls.get('framework_name')
                    except Exception as e:
                        logger.debug(f"Origin classification failed: {e}")
                    analyzed_functions.append(fa)
                except Exception as e:
                    logger.error(f"Error analyzing {i}: {e}")
                    continue
            logger.info("[pass2] propagating interprocedural taint (1 level)...")
            inter_taint = self._propagate_taint_interprocedural(analyzed_functions)
            logger.info(f"[pass2] {len(inter_taint)} functions with tainted params")
            logger.info("[pass3] re-scoring (cross-decompiler + reachability)...")
            self._rescore_with_context(analyzed_functions, inter_taint)
            self._scan_benign_capacity_calls(analyzed_functions)
            logger.info(f"[pass3] {self._suppressed_count} benign capacity call(s) noted")
            logger.info("Scanning interesting strings...")
            interesting_strings = self._scan_interesting_strings()
            logger.info(f"Interesting strings: {len(interesting_strings)}")
            decrypted_strings: List[Dict] = []
            if getattr(self, 'enable_auto_decrypt', True):
                logger.info("Attempting auto-decrypt of encrypted strings...")
                try:
                    ds_list = self._auto_decrypt_strings(
                        analyzed_functions=analyzed_functions,
                        max_results=self.auto_decrypt_max)
                    decrypted_strings = [asdict(d) for d in ds_list]
                    logger.info(f"Decrypted strings: {len(decrypted_strings)}")
                except Exception as e:
                    logger.warning(f"Auto-decrypt failed: {e}")
            import_export_info = self._get_imports_and_exports()
            total_vulns = 0
            suppressed_vulns = 0
            for f in analyzed_functions:
                for v in f.vulnerabilities:
                    if v.suppressed_by:
                        suppressed_vulns += 1
                    else:
                        total_vulns += 1
            total_funcs = len(analyzed_functions)
            complex_funcs = [f for f in analyzed_functions if f.complexity > 20]
            vuln_funcs = [
                f for f in analyzed_functions
                if any(not v.suppressed_by for v in f.vulnerabilities)
            ]
            unreachable_vulns = sum(
                1 for f in analyzed_functions if not f.reachable
                for v in f.vulnerabilities if not v.suppressed_by
            )
            framework_summary = self._build_framework_summary(analyzed_functions)
            try:
                logger.info(
                    f"Framework summary: crt={framework_summary['counts'].get('crt', 0)}, "
                    f"framework={framework_summary['counts'].get('framework', 0)}, "
                    f"library={framework_summary['counts'].get('library', 0)}, "
                    f"app={framework_summary['counts'].get('app', 0)}, "
                    f"unknown={framework_summary['counts'].get('unknown', 0)}")
            except Exception:
                pass
            analysis_results = {
                'binary_info': binary_info,
                'profile': self.profile,
                're_context': re_context,          # ← NOVO
                'mode': mode,
                'entry_chain': self._entry_chain,
                'entry_chain_kind': self._entry_chain_kind,
                'framework_summary': framework_summary,
                'managed_analysis': {
                    key: value for key, value in
                    (getattr(self, '_managed_analysis', {}) or {}).items()
                    if key not in ('functions', 'strings')
                },
                'mitigations': self.mitigations,
                'import_export': import_export_info,
                'functions': analyzed_functions,
                'interesting_strings': interesting_strings,
                'decrypted_strings': decrypted_strings,
                'suppressed_log': self._suppressed_log[:200],
                'statistics': {
                    'total_functions': total_funcs,
                    'total_vulnerabilities': total_vulns,
                    'suppressed_findings': suppressed_vulns + self._suppressed_count,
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
            if getattr(self, 'enable_threat_classification', True):
                logger.info("Classifying threat...")
                try:
                    threat = self._classify_threat(analysis_results)
                    analysis_results['threat_analysis'] = asdict(threat)
                    logger.info(
                        f"Verdict: {threat.verdict} "
                        f"(score {threat.score:.1f}/100) — "
                        f"{'; '.join(threat.reasons[:3]) if threat.reasons else 'no signals'}"
                    )
                except Exception as e:
                    logger.warning(f"Threat classification failed: {e}")
                    analysis_results['threat_analysis'] = None
            # NEW: attack chain narrative
            if getattr(self, 'enable_attack_chain', True):
                logger.info("Building attack chain narrative...")
                try:
                    from .chain import compute_attack_chain
                    chain = compute_attack_chain(analysis_results, self)
                    analysis_results['attack_chain'] = chain
                    logger.info(
                        f"Attack chain: {chain.get('coverage', 0)} phase(s) — "
                        f"{chain.get('summary', '')}"
                    )
                except Exception as e:
                    logger.warning(f"Attack chain failed: {e}")
                    analysis_results['attack_chain'] = None
            return analysis_results
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            return {'error': str(e)}
        finally:
            self._analysis_end = time.time()

