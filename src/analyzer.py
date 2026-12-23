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
from .dynamic import DynamicMixin
from .storage import ReportStore
RESULT_SCHEMA_VERSION = 2


class ReverseEngineerAnalyzer(
        RadareMixin, RulesMixin, VulnerabilityMixin,
        ThreatMixin, DecryptMixin, ReportMixin, ReContextMixin, DynamicMixin):
    def __init__(self, binary_path: str, output_dir: str = "./analysis_output",
                 rules_dir: Optional[str] = None,
                 signatures_dir: Optional[str] = None,
                 limits: str = 'default',
                 max_functions: int = 0):
        self.binary_path = binary_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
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
        self._call_graph: Dict[str, Any] = {
            'forward': {}, 'reverse': {}, 'edge_evidence': [],
        }
        self._reachable: Set[str] = set()
        self._entry_nodes: Set[str] = set()
        self._pe_entry_addr: Optional[str] = None
        self._analysis_entry_addr: Optional[str] = None
        self._managed_entry_addr: Optional[str] = None
        self._managed_analysis: Dict = {}
        self._managed_methods_by_addr: Dict[str, Dict] = {}
        self._path_to_entry: Dict[str, Tuple[int, List[str]]] = {}
        self._reachability_method = 'unknown'
        self._reachability_fallback: Optional[str] = None
        self._secondary_call_edges: List[Dict] = []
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
        self._entry_chain_resolution: Dict = {}
        self._session_start = time.time()
        self._analysis_start: Optional[float] = None
        self._analysis_end: Optional[float] = None
        self._tui_seconds: float = 0.0
        self._cached_sha: Optional[str] = None
        self.mode: str = 'auto'
        # Onda 17 — limits profile (defaults; apply_limits() overrides below).
        # These are read by downstream modules once patched:
        #   max_ranked        → ranking.py (not patched yet; current 25)
        #   dotnet_max_*      → dotnet.py via radare._get_functions (not
        #                       patched yet; current 10000/20000)
        # Fields that take effect IMMEDIATELY in this file:
        #   max_functions, resume_max_code_lines, resume_max_findings,
        #   auto_decrypt_max
        self.limit_profile: str = 'default'
        self.max_ranked: int = 25
        self.dotnet_max_methods: int = 10000
        self.dotnet_max_instructions: int = 20000
        self.apply_limits(limits, max_functions)
    # ------------------------------------------------------------------
    # Onda 17 — limits profile (--limits / --max-functions)
    # ------------------------------------------------------------------
    _LIMIT_PROFILES = {
        'default': {
            'max_functions': 1000,
            'resume_max_code_lines': 300,
            'resume_max_findings': 30,
            'auto_decrypt_max': 20,
            'max_ranked': 25,
            'dotnet_max_methods': 10000,
            'dotnet_max_instructions': 20000,
        },
        'generous': {
            'max_functions': 5000,
            'resume_max_code_lines': 1000,
            'resume_max_findings': 100,
            'auto_decrypt_max': 100,
            'max_ranked': 100,
            'dotnet_max_methods': 50000,
            'dotnet_max_instructions': 50000,
        },
        'unlimited': {
            # Effectively no cap. Not `None` — the pipeline uses
            # `if discovered > self.max_functions` and `None` would break
            # that comparison. 100M is larger than any realistic binary
            # (a 4 GB .text with 4-byte functions would be ~1B entries,
            # but aflj would take hours before we got there).
            'max_functions': 100_000_000,
            'resume_max_code_lines': 100_000_000,
            'resume_max_findings': 10_000_000,
            'auto_decrypt_max': 100_000,
            'max_ranked': 1_000_000,
            'dotnet_max_methods': 10_000_000,
            'dotnet_max_instructions': 10_000_000,
        },
    }
    def apply_limits(self, profile: str = 'default',
                     max_functions: int = 0) -> None:
        """Apply a preset (default/generous/unlimited) + per-field override.
        Safety caps NOT relaxed even under 'unlimited':
- dotnet._MAX_METHOD_BODY_BYTES (2 MB) — protects against a
            malformed PE that claims a multi-GB method body (would OOM
            the process on read).
- The hard cap on `analysis_timeout` (60s per r2 command) is
            unaffected — it's a per-command timeout, not a limit.
        Silent fallback: unknown profile → 'default' (defensive).
        """
        if profile not in self._LIMIT_PROFILES:
            logger.warning(
                f"Unknown limits profile '{profile}'; using 'default'")
            profile = 'default'
        self.limit_profile = profile
        cfg = dict(self._LIMIT_PROFILES[profile])
        if max_functions and max_functions > 0:
            cfg['max_functions'] = int(max_functions)
        self.max_functions = cfg['max_functions']
        self.resume_max_code_lines = cfg['resume_max_code_lines']
        self.resume_max_findings = cfg['resume_max_findings']
        self.auto_decrypt_max = cfg['auto_decrypt_max']
        self.max_ranked = cfg['max_ranked']
        self.dotnet_max_methods = cfg['dotnet_max_methods']
        self.dotnet_max_instructions = cfg['dotnet_max_instructions']
        logger.info(
            f"Limits applied (profile={profile}"
            f"{', max_functions override=' + str(max_functions) if max_functions else ''}): "
            f"max_functions={self.max_functions}, "
            f"resume_max_code_lines={self.resume_max_code_lines}, "
            f"resume_max_findings={self.resume_max_findings}, "
            f"auto_decrypt_max={self.auto_decrypt_max}, "
            f"max_ranked={self.max_ranked}, "
            f"dotnet_max_methods={self.dotnet_max_methods}, "
            f"dotnet_max_instructions={self.dotnet_max_instructions}")
    def get_cached_sha(self) -> Optional[str]:
        """Return the file's SHA256, computing and caching on first call.
        Used by quit() for annotation + work-time persistence, and by
        rpda.py to avoid recomputing the hash after analysis.
        """
        if self._cached_sha:
            return self._cached_sha
        try:
            self._cached_sha = self._compute_file_sha256()
        except Exception as e:
            logger.debug(f"SHA256 computation failed: {e}")
        return self._cached_sha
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
        sha = self.get_cached_sha()
        # Onda 17 — persist per-SHA session timing (annotations.json _meta)
        try:
            from .annotations import AnnotationStore
            store = AnnotationStore()
            if sha:
                prev = store.get_session_meta(sha) or {}
                session = self.get_session_meta()
                session['cumulative_seconds'] = (
                    prev.get('cumulative_seconds', 0)
                    + session.get('total_seconds', 0))
                store.set_session_meta(sha, session)
        except Exception as e:
            logger.debug(f"Session meta save failed: {e}")
        # Onda 17 — persist work time (worktime.json)
        # CLI record = the batch analysis window (start..end of
        # run_full_analysis). TUI record = accumulated by record_tui_time.
        # Both are independent entries; the report's Total = CLI + TUI.
        try:
            from .worktime import WorkTimeStore
            wt = WorkTimeStore()
            cli_seconds = 0.0
            if self._analysis_start and self._analysis_end:
                cli_seconds = max(
                    0.0, self._analysis_end - self._analysis_start)
            if cli_seconds >= 1.0:
                wt.record_session(
                    self._analysis_start, self._analysis_end,
                    kind='cli', mode=self.mode, sha256=sha)
            if self._tui_seconds >= 1.0:
                now = time.time()
                wt.record_session(
                    now - self._tui_seconds, now,
                    kind='tui', mode=self.mode, sha256=sha)
        except Exception as e:
            logger.debug(f"Work time save failed: {e}")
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
        combined_reverse = self._call_graph.get('reverse', {}) or {}
        hub_addrs = {
            addr for addr, callers in combined_reverse.items()
            if len(callers) >= ORIGIN_HUB_CALLERS
        }
        for fa in analysis_results.get('functions', []):
            try:
                addr = self._normalize_addr(
                    getattr(fa, 'address', None) if hasattr(fa, 'address')
                    else None)
                hop = None
                if addr and self._path_to_entry.get(addr):
                    hop = self._path_to_entry[addr][0]
                call_count = len(combined_reverse.get(addr, set())) if addr else 0
                cls = self._classify_function_origin(
                    getattr(fa, 'name', '') or '',
                    getattr(fa, 'address', '') or '',
                    complexity=getattr(fa, 'complexity', 0) or 0,
                    is_entry_chain=bool(addr and addr in chain_addrs),
                    hop_from_entry=hop,
                    call_count=call_count,
                    is_hub=(addr in hub_addrs) if addr else False,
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
        # Only release the r2 process; never run analysis/IO from a
        # finalizer (interpreter shutdown makes that unreliable). Prefer
        # the context manager or an explicit quit().
        try:
            r2 = getattr(self, 'r2', None)
            proc = getattr(r2, 'process', None)
            if proc is not None and proc.poll() is None:
                proc.kill()
        except Exception:
            pass
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.quit()
        return False
    def _build_analysis_quality(self, discovered_count: int,
                                selected_count: int,
                                analyzed_functions: List[FunctionAnalysis],
                                attempted_count: int,
                                failed_count: int) -> Dict:
        """Summarize analysis coverage and evidence without implying certainty."""
        selected_addrs = {
            self._normalize_addr(getattr(function, 'address', None))
            for function in analyzed_functions
        }
        selected_addrs.discard(None)
        edge_evidence = self._call_graph.get('edge_evidence') or []
        primary_edge_pairs = {
            (caller, callee)
            for caller, callees in (
                self._call_graph.get('forward') or {}).items()
            for callee in callees
        }
        secondary_edge_pairs = {
            (edge.get('caller'), edge.get('callee'))
            for edge in getattr(self, '_secondary_call_edges', [])
            if edge.get('caller') and edge.get('callee')
        }
        secondary_edge_pairs.discard((None, None))
        combined_edge_pairs = primary_edge_pairs | secondary_edge_pairs
        graph_nodes: Set[str] = set()
        source_counts: Dict[str, int] = defaultdict(int)
        for edge in edge_evidence:
            caller = edge.get('caller')
            callee = edge.get('callee')
            if caller:
                graph_nodes.add(caller)
            if callee:
                graph_nodes.add(callee)
            for source in edge.get('sources') or []:
                source_counts[source.get('name', 'unknown')] += 1
        reachable = set(getattr(self, '_reachable', set()) or set())
        completed_count = len(analyzed_functions)
        analyzed_count = max(0, attempted_count - failed_count)
        decompiled_count = sum(
            1 for function in analyzed_functions
            if getattr(function, 'decompiler_used', None)
            not in ('error', 'metadata-only', 'n/a', None)
        )
        partial_count = sum(
            1 for function in analyzed_functions
            if getattr(function, 'analysis_error', None)
            or getattr(function, 'decompiler_used', None)
            in ('dncil-partial', 'metadata-only')
        )
        roots = sorted(getattr(self, '_entry_nodes', set()) or set())
        evidence_limit = 1000
        return {
            'functions': {
                'discovered': discovered_count,
                'selected': selected_count,
                'attempted': attempted_count,
                'analyzed': analyzed_count,
                'completed': completed_count,
                'failed': failed_count,
                'omitted_by_limit': max(0, discovered_count - selected_count),
                'limit': self.max_functions,
                'truncated': discovered_count > selected_count,
                'decompiled': decompiled_count,
                'partial_or_metadata_only': partial_count,
                'analyzed_ratio': round(
                    analyzed_count / selected_count, 4)
                    if selected_count else 0.0,
            },
            'call_graph': {
                'build_info': self._call_graph.get('build_info', {}),
                'edge_count': len(combined_edge_pairs),
                'primary_edge_count': len(primary_edge_pairs),
                'decompiled_edge_count': len(secondary_edge_pairs),
                'decompiled_only_edge_count': len(
                    secondary_edge_pairs - primary_edge_pairs),
                'edge_sources': dict(sorted(source_counts.items())),
                'function_endpoints': len(graph_nodes),
                'selected_function_endpoint_coverage': round(
                    len(graph_nodes & selected_addrs) / selected_count, 4)
                    if selected_count else 0.0,
                'edge_evidence': edge_evidence[:evidence_limit],
                'edge_evidence_omitted': max(
                    0, len(edge_evidence) - evidence_limit),
            },
            'reachability': {
                'method': getattr(
                    self, '_reachability_method', 'unknown'),
                'fallback_reason': getattr(
                    self, '_reachability_fallback', None),
                'entry_roots': roots,
                'indirect_edges': len(getattr(self, '_indirect_edges', []) or []),
                'indirect_data_roots': getattr(self, '_indirect_roots_added', 0),
                'reachable_functions': len(reachable),
                'selected_reachable_functions': len(
                    selected_addrs & reachable),
                'selected_reachable_ratio': round(
                    len(selected_addrs & reachable) / selected_count, 4)
                    if selected_count else 0.0,
            },
            'entrypoint_resolution': getattr(
                self, '_entry_chain_resolution', {}),
        }
    def _reconcile_architecture_profile(self, toolchain: Dict) -> None:
        """Prefer the PE COFF machine over a conflicting r2 profile hint."""
        pe_arch = str(toolchain.get('arch') or '').strip()
        if not pe_arch or pe_arch.startswith('unknown'):
            return
        profile = getattr(self, 'profile', None)
        if not isinstance(profile, dict):
            return
        indicators = profile.get('indicators')
        if not isinstance(indicators, list):
            indicators = []
            profile['indicators'] = indicators
        r2_arch = profile.get('radare2_architecture')
        if not isinstance(r2_arch, str) or not r2_arch:
            for indicator in indicators:
                if isinstance(indicator, str) and indicator.startswith('arch='):
                    r2_arch = indicator.split('=', 1)[1].strip()
                    break
        if isinstance(r2_arch, str) and r2_arch:
            profile['radare2_architecture'] = r2_arch
        else:
            r2_arch = None
        normalize = {
            'amd64': 'x64',
            'x86_64': 'x64',
            'i386': 'x86',
            'i486': 'x86',
            'i586': 'x86',
            'i686': 'x86',
            'aarch64': 'arm64',
        }
        selected_normalized = normalize.get(pe_arch.lower(), pe_arch.lower())
        r2_normalized = (
            normalize.get(r2_arch.lower(), r2_arch.lower())
            if r2_arch else None
        )
        indicators[:] = [
            item for item in indicators
            if not isinstance(item, str)
            or not item.startswith(('arch=', 'architecture conflict:'))
        ]
        indicators.append(f'arch={pe_arch} (PE COFF machine)')
        profile['architecture'] = pe_arch
        profile['architecture_source'] = 'PE COFF machine'
        profile['architecture_confidence'] = 'high'
        if r2_normalized and r2_normalized != selected_normalized:
            profile['architecture_conflict'] = {
                'radare2': r2_arch,
                'pe': pe_arch,
                'selected': pe_arch,
                'reason': 'PE COFF machine is the selected architecture source',
            }
            indicators.append(
                f'architecture conflict: Radare2={r2_arch}, PE={pe_arch}; '
                'using PE')
            logger.warning(
                "Architecture conflict: Radare2 reports %s, PE reports %s; "
                "using PE COFF machine", r2_arch, pe_arch)
        else:
            profile.pop('architecture_conflict', None)
    def _prioritize_functions_for_cap(self, functions: List[Dict],
                                       limit: int) -> List[Dict]:
        """Order discovered functions by analyst risk before the hard cap.
        Only 1000 of e.g. 8548 functions get the expensive decompile+taint
        pass, so which 1000 matters. Previously this was just aflj's own
        order (roughly address order), which meant large binaries almost
        always analyzed CRT/startup code and missed deep application logic.
        This scores every function from already-computed, free data (no
        extra r2 calls) and keeps the entry chain unconditionally.
        """
        reverse_graph = (self._call_graph or {}).get('reverse', {}) or {}
        reachable = getattr(self, '_reachable', None) or set()
        path_map = getattr(self, '_path_to_entry', None) or {}
        chain_addrs = {
            self._normalize_addr(c.get('addr'))
            for c in (getattr(self, '_entry_chain', None) or [])
            if c.get('addr')
        }
        library_prefixes = (
            'sym.imp.', 'reloc.', 'imp.', 'sym.reloc.', 'fcn.crt',
            'loc.', 'sub.', '__',
        )
        def score(fn: Dict) -> Tuple[float, float]:
            addr = self._normalize_addr(fn.get('addr'))
            name = fn.get('name', '') or ''
            s = 0.0
            if addr and addr in chain_addrs:
                s += 1000.0  # always kept, sorts first
            if addr and addr in reachable:
                s += 50.0
            if addr and addr in path_map:
                dist = path_map[addr][0]
                if dist is not None and dist >= 0:
                    s += max(0.0, 20.0 - dist)
            in_degree = len(reverse_graph.get(addr, ())) if addr else 0
            s += min(in_degree, 15) * 1.5
            if name.startswith(library_prefixes):
                s -= 12.0
            if name.startswith('sym.') and not name.startswith('sym.imp.'):
                s += 3.0  # named, non-import symbol: likely app code
            size = fn.get('size', 0) or 0
            try:
                s += min(float(size) / 256.0, 8.0)
            except (TypeError, ValueError):
                pass
            try:
                addr_val = int(addr, 16) if addr else 0
            except (TypeError, ValueError):
                addr_val = 0
            return (-s, float(addr_val))
        ordered = sorted(functions, key=score)
        return ordered[:limit]
    def _stage(self, name: str, fn, default=None):
        """Run an optional pipeline stage; a failure is recorded in
        `self._stage_errors` and `default` is returned, so one broken stage
        no longer discards hours of work on a large binary."""
        t0 = time.time()
        try:
            return fn()
        except Exception as e:
            logger.error(f"[stage:{name}] failed: {type(e).__name__}: {e}")
            errs = self.__dict__.setdefault('_stage_errors', [])
            errs.append({'stage': name,
                         'error': f"{type(e).__name__}: {e}"[:240]})
            return default
        finally:
            logger.debug(f"[stage:{name}] {time.time() - t0:.1f}s")
    def run_full_analysis(self, mode: str = 'auto') -> Dict:
        logger.info("Starting full analysis...")
        start_time = time.time()
        self.mode = mode
        self._analysis_start = start_time
        self._stage_errors = []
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
                self._reconcile_architecture_profile(tc)
            except Exception as e:
                logger.warning(f"RE context gathering failed: {e}")
                re_context = {}
                tc = {}
            try:
                compiler_str = str(tc.get('compiler') or '').lower()
                pdb_path = str(tc.get('pdb_path') or '').lower()
                is_msvc = (
                    'msvc' in compiler_str
                    or bool(pdb_path and pdb_path.endswith('.pdb'))
                )
                if is_msvc:
                    corrected = False
                    if self.profile.get('language') in ('pascal', 'nsis'):
                        logger.info(
                            f"Profile corrected: {self.profile['language']} -> c "
                            "(PDB says MSVC)")
                        self.profile['language'] = 'c'
                        self.profile['confidence'] = 'high'
                        indicators = self.profile.setdefault('indicators', [])
                        indicators.append('PDB: MSVC (overrides string-based FP)')
                        corrected = True
                    if self.profile.get('framework') in ('nsis', 'inno_setup'):
                        logger.info(
                            f"Framework corrected: {self.profile['framework']} -> None "
                            "(PDB says MSVC)")
                        self.profile['framework'] = None
                        indicators = self.profile.setdefault('indicators', [])
                        indicators.append('PDB: MSVC framework override')
                        corrected = True
                    if corrected:
                        self._apply_profile_to_security_rules()
            except Exception as e:
                logger.debug(f"Profile PDB correction failed: {e}")
            self._call_graph = self._build_call_graph()
            n_edges = sum(len(v) for v in self._call_graph['forward'].values())
            logger.info(f"Call graph: {n_edges} edges")
            # Onda 17 — Eixo A: resolve WinMain / main / DllMain via CRT chain
            try:
                is_dll = bool(tc.get('is_dll', False))
                winmain = self._resolve_winmain(is_dll=is_dll)
                self._entry_chain = winmain.get('chain', []) or []
                self._entry_chain_kind = winmain.get('kind', 'unknown')
                self._entry_chain_resolution = (
                    winmain.get('resolution') or {})
                if winmain.get('winmain_addr'):
                    self._analysis_entry_addr = winmain['winmain_addr']
                    logger.info(
                        f"Entry chain: {self._entry_chain_kind} "
                        f"({len(self._entry_chain)} hops), "
                        f"app_entry @ {self._analysis_entry_addr}")
            except Exception as e:
                logger.warning(f"Entry chain resolution failed: {e}")
            try:
                at = self._add_address_taken_edges(functions)
                logger.info(f"Address-taken references: {at['refs']} refs, {at['edges']} code edge(s), "
                            f"{at['data_roots']} data-pointer root(s)")
            except Exception as e:
                logger.warning(f"Address-taken analysis failed: {e}")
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
            discovered_function_count = len(functions)
            if discovered_function_count > self.max_functions:
                functions = self._prioritize_functions_for_cap(
                    functions, self.max_functions)
                logger.info(
                    f"Function cap: {discovered_function_count} discovered, "
                    f"{self.max_functions} selected by risk priority "
                    f"(entry-proximity, in-degree, non-library name, size)")
            selected_function_count = len(functions)
            primary_reverse = self._call_graph.get('reverse', {}) or {}
            hub_addrs = {
                addr for addr, callers in primary_reverse.items()
                if len(callers) >= ORIGIN_HUB_CALLERS
            }
            logger.info(
                f"Origin hub set: {len(hub_addrs)} functions with "
                f">= {ORIGIN_HUB_CALLERS} callers")
            logger.info(f"Analyzing {len(functions)} functions...")
            analyzed_functions = []
            analysis_exception_count = 0
            analysis_exception_samples = []
            analysis_attempted_count = 0
            # Loop-invariant: was rebuilt for every function (O(n*chain)).
            pass1_chain_addrs = {
                self._normalize_addr(c.get('addr'))
                for c in (self._entry_chain or []) if c.get('addr')
            }
            pass1_reverse = self._call_graph.get('reverse', {}) or {}
            for i, func in enumerate(functions):
                analysis_attempted_count += 1
                try:
                    if i % 10 == 0:
                        logger.info(f"[pass1] {i+1}/{len(functions)}: {func.get('name', '?')}")
                    fa = self._analyze_function(func)
                    # Onda 17 — Eixo F: classify function origin
                    try:
                        addr = self._normalize_addr(func.get('addr'))
                        is_chain = bool(addr and addr in pass1_chain_addrs)
                        hop = None
                        if addr and self._path_to_entry.get(addr):
                            hop = self._path_to_entry[addr][0]
                        call_count = (
                            len(pass1_reverse.get(addr, []))
                            if addr else 0)
                        origin_mode = 'deep' if mode == 'analytic' else 'fast'
                        cls = self._classify_function_origin(
                            fa.name, fa.address,
                            complexity=fa.complexity,
                            is_entry_chain=is_chain,
                            hop_from_entry=hop,
                            call_count=call_count,
                            is_hub=(addr in hub_addrs) if addr else False,
                            mode=origin_mode)
                        fa.origin = cls['origin']
                        fa.origin_confidence = cls['confidence']
                        fa.origin_evidence = cls['evidence']
                        fa.framework_name = cls.get('framework_name')
                    except Exception as e:
                        logger.debug(f"Origin classification failed: {e}")
                    analyzed_functions.append(fa)
                except Exception as e:
                    analysis_exception_count += 1
                    if len(analysis_exception_samples) < 20:
                        analysis_exception_samples.append({
                            'name': func.get('name', '?'),
                            'addr': func.get('addr'),
                            'error': f"{type(e).__name__}: {e}"[:240],
                        })
                    logger.error(f"Error analyzing {i}: {e}")
                    continue
            secondary_reverse = self._build_secondary_reverse_map(
                analyzed_functions)
            primary_reverse = self._call_graph.get('reverse', {}) or {}
            combined_reverse = defaultdict(set)
            for addr, callers in primary_reverse.items():
                combined_reverse[addr].update(callers)
            for addr, callers in secondary_reverse.items():
                combined_reverse[addr].update(callers)
            self._call_graph['reverse'] = dict(combined_reverse)
            evidence_by_edge = {}
            for edge in self._call_graph.get('edge_evidence') or []:
                key = (edge.get('caller'), edge.get('callee'))
                if key[0] and key[1]:
                    evidence_by_edge[key] = {
                        item.get('name'): item
                        for item in edge.get('sources') or []
                    }
            for edge in self._secondary_call_edges:
                key = (edge.get('caller'), edge.get('callee'))
                if not key[0] or not key[1]:
                    continue
                sources = evidence_by_edge.setdefault(key, {})
                sources['decompiled_name_match'] = {
                    'name': 'decompiled_name_match',
                    'confidence': 0.45,
                }
            self._call_graph['edge_evidence'] = [
                {
                    'caller': caller,
                    'callee': callee,
                    'sources': [
                        source_map[name]
                        for name in sorted(source_map)
                    ],
                }
                for (caller, callee), source_map
                in sorted(evidence_by_edge.items())
            ]
            n_secondary = sum(
                len(callers) for callers in secondary_reverse.values())
            logger.info(
                f"Secondary call graph: {n_secondary} caller edges "
                f"from decompiled code")
            chain_addrs = {
                self._normalize_addr(c.get('addr'))
                for c in self._entry_chain if c.get('addr')
            }
            origin_mode = 'deep' if mode == 'analytic' else 'fast'
            hub_addrs = {
                addr for addr, callers in combined_reverse.items()
                if len(callers) >= ORIGIN_HUB_CALLERS
            }
            for fa in analyzed_functions:
                addr = self._normalize_addr(
                    getattr(fa, 'address', None))
                hop = None
                if addr and self._path_to_entry.get(addr):
                    hop = self._path_to_entry[addr][0]
                call_count = len(combined_reverse.get(addr, set())) if addr else 0
                try:
                    cls = self._classify_function_origin(
                        fa.name, fa.address,
                        complexity=fa.complexity,
                        is_entry_chain=bool(addr and addr in chain_addrs),
                        hop_from_entry=hop,
                        call_count=call_count,
                        is_hub=(addr in hub_addrs) if addr else False,
                        mode=origin_mode)
                    fa.origin = cls['origin']
                    fa.origin_confidence = cls['confidence']
                    fa.origin_evidence = cls['evidence']
                    fa.framework_name = cls.get('framework_name')
                except Exception as e:
                    logger.debug(f"Origin reclassification failed: {e}")
            logger.info("[pass2] propagating interprocedural taint (1 level)...")
            inter_taint = self._propagate_taint_interprocedural(analyzed_functions)
            logger.info(f"[pass2] {len(inter_taint)} functions with tainted params")
            logger.info("[pass3] re-scoring (cross-decompiler + reachability)...")
            self._rescore_with_context(analyzed_functions, inter_taint)
            self._scan_benign_capacity_calls(analyzed_functions)
            logger.info(f"[pass3] {self._suppressed_count} benign capacity call(s) noted")
            logger.info("Scanning interesting strings...")
            interesting_strings = self._stage(
                'interesting_strings', self._scan_interesting_strings, [])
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
            import_export_info = self._stage(
                'imports_exports', self._get_imports_and_exports,
                {'imports': [], 'exports': []})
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
            internal_analysis_failures = sum(
                1 for function in analyzed_functions
                if getattr(function, 'decompiler_used', None) == 'error'
            )
            analysis_quality = self._build_analysis_quality(
                discovered_function_count,
                selected_function_count,
                analyzed_functions,
                analysis_attempted_count,
                analysis_exception_count + internal_analysis_failures,
            )
            analysis_quality['function_error_samples'] = (
                analysis_exception_samples)
            analysis_quality['stage_errors'] = list(
                getattr(self, '_stage_errors', []))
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
                # Bump when the JSON shape changes; readers (--show,
                # --compare, DB) must tolerate older/missing versions.
                'schema_version': RESULT_SCHEMA_VERSION,
                'binary_info': binary_info,
                'profile': self.profile,
                're_context': re_context,          # ← NOVO
                'mode': mode,
                'entry_chain': self._entry_chain,
                'entry_chain_kind': self._entry_chain_kind,
                'entry_chain_resolution': self._entry_chain_resolution,
                'framework_summary': framework_summary,
                'analysis_quality': analysis_quality,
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
            try:
                from . import dotnet_embedded as _de
                _emb = _de.extract(self.binary_path)
                if _emb.get('present'):
                    _de.analyze_embedded(self.binary_path, _emb)
                    analysis_results['dotnet_embedded'] = _emb
            except Exception as e:
                logger.debug(f"embedded .NET scan failed: {e}")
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

