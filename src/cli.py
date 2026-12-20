"""Command Line Interface for rpda."""
import argparse
import traceback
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
from .batch import run_batch_mode
from .config import _env_int, _env_str
def main():
    parser = argparse.ArgumentParser(
        description="Reverse-engineering of binaries with Radare2.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python rpda.py /usr/bin/ls\n"
            "  python rpda.py -L -V --llm-stream /usr/bin/ls\n"
            "  python rpda.py --gen-harnesses /usr/bin/ls\n"
            "  python rpda.py --gen-yara /usr/bin/ls\n"
            "  python rpda.py --explain /usr/bin/ls\n"
            "  python rpda.py --compare analysis_output/analysis_OLD.json /usr/bin/ls\n"
            "  python rpda.py --rules ./rules /usr/bin/ls\n"
            "  python rpda.py --ghidra /usr/bin/ls\n"
            "  python rpda.py --emulate 0x401234 --emulate-arg rdi=buf --emulate-dump rdi /usr/bin/ls\n"
            "  python rpda.py --batch ./samples -o ./batch_output\n"
            "  python rpda.py --no-suppress /usr/bin/ls\n"
            "  python rpda.py --signatures-dir ./signatures /usr/bin/ls\n"
            "\n"
            "Supported environment variables (LLM):\n"
            "  RPDA_LLM_URL      base URL    (default: http://127.0.0.1:8000/v1)\n"
            "  RPDA_LLM_API_KEY  API key     (default: empty = no Authorization)\n"
            "  RPDA_LLM_MODEL    model       (default: qwen3-colibri)\n"
            "  RPDA_LLM_TIMEOUT  timeout sec (default: 600)\n"
            "  RPDA_LLM_TOP      top-N       (default: 10)\n"
            "  RPDA_LLM_MAX_LINES line limit (default: 300)\n"
            "\n"
            "Flags --llm-* have precedence over environment variables.\n"
        ),
    )
    parser.add_argument("binary_path", nargs='?',
                        help="Path to binary (or directory in --batch mode)")
    parser.add_argument("--output-dir", "-o", default="./analysis_output")
    parser.add_argument(
        '--mode',
        choices=['auto', 'malware', 'explore', 'analytic'],
        default='auto',
        help=(
            'auto (default): decide by threat verdict; '
            'malware: attacker view (START HERE, attack chain); '
            'explore: analyst view (entry chain, capabilities); '
            'analytic: explore + deep origin classification'))
    parser.add_argument(
        '--limits',
        choices=['default', 'generous', 'unlimited'],
        default='default',
        help=(
            'Analysis caps preset. default: 1000 functions, 25 ranked, etc. '
            'generous: 5000 / 100 / large .NET caps. '
            'unlimited: no caps (safety caps in .NET body reader kept). '
            'Overridden by --max-functions if that is > 0.'))
    parser.add_argument(
        '--max-functions', type=int, default=0,
        help=(
            'Maximum functions to analyze per binary. '
            '0 (default) = use the --limits profile.'))
    parser.add_argument(
        '--worktime', action='store_true',
        help='Print work time report (today/week/month/semester/year/total) '
             'and exit')
    parser.add_argument("--rules", default=None,
                        help="Directory with custom rules and playbooks "
                             "(*.yaml, *.yml, *.json)")
    parser.add_argument("--signatures-dir", default=None,
                        help="Directory with signatures/ (default: ./signatures)")
    parser.add_argument("--llm", "-L", "--L", action="store_true", dest="llm",
                        help="Verify findings with local LLM (Colibri)")
    parser.add_argument("--llm-top", type=int,
                        default=_env_int("RPDA_LLM_TOP", 10),
                        help="Top-N findings (or RPDA_LLM_TOP)")
    parser.add_argument("--llm-max-lines", type=int,
                        default=_env_int("RPDA_LLM_MAX_LINES", 300),
                        help="Max pseudocode lines (or RPDA_LLM_MAX_LINES)")
    parser.add_argument("--llm-model",
                        default=_env_str("RPDA_LLM_MODEL", "qwen3-colibri"),
                        help="Model (or RPDA_LLM_MODEL)")
    parser.add_argument("--llm-url",
                        default=_env_str("RPDA_LLM_URL", "http://127.0.0.1:8000/v1"),
                        help="Base URL (or RPDA_LLM_URL)")
    parser.add_argument("--llm-api-key",
                        default=_env_str("RPDA_LLM_API_KEY", ""),
                        help="API key (or RPDA_LLM_API_KEY). Empty = no Authorization")
    parser.add_argument("--llm-timeout", type=int,
                        default=_env_int("RPDA_LLM_TIMEOUT", 600),
                        help="Timeout (sec) (or RPDA_LLM_TIMEOUT)")
    parser.add_argument("--llm-no-tools", action="store_true")
    parser.add_argument("--llm-tool-rounds", type=int, default=3)
    parser.add_argument("--llm-verbose", "-V", action="store_true")
    parser.add_argument("--llm-stream", action="store_true")
    parser.add_argument("--llm-audit", action="store_true",
                        help="Second pass: search for false negatives (audit)")
    parser.add_argument("--llm-audit-only", action="store_true",
                        help="Only audit (skip verification)")
    parser.add_argument("--gen-harnesses", action="store_true",
                        help="Generate C harness for each high-confidence finding")
    parser.add_argument("--harness-min-conf", type=float, default=0.8)
    parser.add_argument("--compare", metavar="BASELINE_JSON",
                        help="Compare with previous analysis and produce delta")
    parser.add_argument("--no-threat", action="store_true",
                        help="Skip threat classification (packing/crypto/IOC/shellcode)")
    parser.add_argument("--no-playbooks", action="store_true",
                        help="Skip playbook matching (behavioral family classification)")
    parser.add_argument("--no-decrypt", action="store_true",
                        help="Skip auto-decrypt of encrypted strings via ESIL")
    parser.add_argument("--no-attack-chain", action="store_true",
                        help="Skip attack chain narrative (kill-chain ordered)")
    parser.add_argument("--editor", default=None,
                        help="External editor for TUI `O` action "
                             "(default: $RPDA_EDITOR > ~/.rpda/config.json "
                             "> $EDITOR > $VISUAL > a2 > nano > vim)")
    parser.add_argument("--tui", action="store_true",
                        help="Open interactive TUI after analysis "
                             "(requires: pip install textual)")
    parser.add_argument("--decrypt-max", type=int, default=20,
                        help="Max decrypted strings to recover (default: 20)")
    parser.add_argument("--no-suppress", "--include-suppressed", action="store_true",
                        dest="include_suppressed",
                        help="Do not suppress vulnerabilities matching benign capabilities")
    parser.add_argument("--gen-yara", action="store_true",
                        help="Generate a YARA rule for this binary")
    parser.add_argument("--yara-name", default=None,
                        help="Custom name for the YARA rule")
    parser.add_argument("--explain", action="store_true",
                        help="Print detailed verdict reasoning (step-by-step)")
    parser.add_argument("--ghidra", action="store_true",
                        help="Export bookmarks/comments as a Ghidra Python script")
    parser.add_argument("--emulate", metavar="ADDR", default=None,
                        help="Emulate the function at ADDR using ESIL")
    parser.add_argument("--emulate-arg", action="append", default=None,
                        metavar="REG=VAL",
                        help="Register setup for emulation (e.g. rdi=0x10000). Repeatable.")
    parser.add_argument("--emulate-mem", action="append", default=None,
                        metavar="ADDR=DATA",
                        help="Memory setup for emulation (e.g. 0x10000=AAAA). Repeatable.")
    parser.add_argument("--emulate-dump", default=None,
                        help="Register or address to dump 64 bytes after emulation")
    parser.add_argument("--emulate-steps", type=int, default=2000,
                        help="Max ESIL steps (default: 2000)")
    parser.add_argument("--batch", action="store_true",
                        help="Batch mode: analyze every file in binary_path directory")
    
    # Argumentos de Storage & History & Run-tag (Fix 1)
    parser.add_argument("--no-save", action="store_true",
                        help="Do NOT persist analysis to local DB (default: persists to ~/.rpda)")
    parser.add_argument("--save", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--db-dir", default=None,
                        help="Override DB directory (default: ~/.rpda)")
    parser.add_argument("--history", action="store_true",
                        help="List recent analyses and exit")
    parser.add_argument("--history-limit", type=int, default=20)
    parser.add_argument("--show", metavar="SHA256",
                        help="Show a saved report and exit")
    parser.add_argument("--search", metavar="QUERY",
                        help="Search saved strings (FTS5) and exit")
    parser.add_argument("--search-ioc", metavar="VALUE",
                        help="Search saved IOCs and exit")
    parser.add_argument("--search-family", metavar="FAMILY",
                        help="Search saved samples by family and exit")
    dg = parser.add_argument_group("dynamic verification (Valgrind)")
    dg.add_argument("--dynamic-verify", action="store_true",
                    help="run the binary under Valgrind (sandboxed) and attach evidence to findings")
    dg.add_argument("--dynamic-backend", default="auto", choices=["auto", "valgrind", "emulate", "wine", "mono"],
                    help="auto: ELF->valgrind, PE->emulation (speakeasy)")
    dg.add_argument("--dynamic-sandbox", default="auto",
                    choices=["auto", "bwrap", "firejail", "docker", "none"])
    dg.add_argument("--dynamic-unsafe", action="store_true",
                    help="allow running with NO sandbox (never for suspicious samples)")
    dg.add_argument("--dynamic-allow-malware", action="store_true",
                    help="allow executing suspicious samples (sandbox required)")
    dg.add_argument("--dynamic-yes", action="store_true", help="skip confirmation prompt")
    dg.add_argument("--dynamic-timeout", type=int, default=60)
    dg.add_argument("--dynamic-input", action="append", default=[], metavar="FILE",
                    help="seed input file (repeatable); use @@ in --dynamic-args as its path")
    dg.add_argument("--dynamic-args", default="", help="extra argv (shlex-split, @@ = input file)")
    dg.add_argument("--dynamic-no-mutations", action="store_true")
    dg.add_argument("--dynamic-wine", action="store_true",
                    help="PE: also EXECUTE the sample under sandboxed Wine (+relay API trace) next to the "
                         "emulation; suspicious samples need --dynamic-allow-malware")
    dg.add_argument("--dynamic-wine-gui", action="store_true",
                    help="PE: run under sandboxed Wine with a VISIBLE window (nested X server) so you can "
                         "interact with GUI programs; implies --dynamic-wine; needs bwrap + Xephyr")
    dg.add_argument("--dynamic-no-deep", action="store_true",
                    help="Emulation: do not call suspicious functions directly after an early stop")
    dg.add_argument("--dynamic-max-scenarios", type=int, default=8)
    dg.add_argument("--dynamic-image", default="rpda-valgrind", help="docker image with valgrind")
    dg.add_argument("--dynamic-base", default=None, help="override load base (hex)")
    parser.add_argument("--show-all-data", action="store_true",
                        help="Do not truncate dynamic/embedded/cross-reference data in the reports "
                             "(all APIs, events, IOCs, missing imports, full evidence)")
    parser.add_argument("--run-tag", "-x", default=None,
                        help="Tag for this run (e.g. 'baseline', 'exp'). "
                             "Output files: analysis-<tag>[-N].{json,txt}")
    
    args = parser.parse_args()
    if args.max_functions < 0:
        parser.error(
            '--max-functions must be >= 0 (0 = use --limits profile)')
    # ---- --worktime: standalone command (no binary required) ----
    if args.worktime:
        try:
            from .worktime import WorkTimeStore
            print(WorkTimeStore().format_report())
        except Exception as e:
            print(f"Error reading work time: {e}")
            sys.exit(1)
        sys.exit(0)
    # ---- Info commands (no binary needed) ----
    store = None
    if (args.history or args.show or args.search
            or args.search_ioc or args.search_family):
        try:
            from .storage import ReportStore
            store = ReportStore(args.db_dir)
        except Exception as e:
            print(f"Error opening DB: {e}")
            sys.exit(1)
    if args.history:
        rows = store.history(args.history_limit)
        if not rows:
            print(f"No saved analyses in {store.db_path}")
            sys.exit(0)
        print(f"History — {len(rows)} entr{'y' if len(rows)==1 else 'ies'} "
              f"(DB: {store.db_path})")
        print()
        print(f"{'SHA256':<64}  {'VERDICT':<16}  {'SCORE':>6}  "
              f"{'EVID':>4}  {'FAMILY':<26}  ANALYZED")
        print("-" * 160)
        for rw in rows:
            print(
                f"{rw['sha256']:<64}  "
                f"{(rw['verdict'] or '?'):<16}  "
                f"{(rw['score'] or 0):>6.1f}  "
                f"{(rw.get('evidence_support') or 0):>4d}  "
                f"{(rw['family'] or '-'):<26}  "
                f"{(rw['analyzed_at'] or '?')}"
            )
        print()
        print(f"Tip: python rpda.py --show <sha256>")
        sys.exit(0)
    if args.show:
        report = store.load(args.show)
        if not report:
            print(f"Not found: {args.show}")
            sys.exit(1)
        if getattr(args, 'tui', False):
            try:
                from .tui import run_tui, is_available
                if not is_available():
                    print("Error: textual not installed.")
                    print("Install: pip install textual")
                    sys.exit(1)
                run_tui(
                    report,
                    analyzer=None,
                    mode=(report.get('mode') or 'auto'),
                )
                sys.exit(0)
            except Exception as e:
                print(f"TUI failed: {e}; falling back to JSON")
        print(json.dumps(report, indent=2, default=str))
        sys.exit(0)
        
    if args.search:
        results = store.search_strings(args.search)
        if not results:
            print(f"No match(es) found for query '{args.search}'")
            sys.exit(0)
        print(f"Found {len(results)} match(es) for '{args.search}':\n")
        for rw in results:
            print(f"  {rw['sha256'][:16]}...  {rw['verdict']:<14}  {rw['name']}")
            print(f"    {rw['text'][:120]}")
        sys.exit(0)
        
    if args.search_ioc:
        results = store.search_ioc(args.search_ioc)
        if not results:
            print(f"No IOC match(es) found for value '{args.search_ioc}'")
            sys.exit(0)
        print(f"Found {len(results)} IOC match(es):\n")
        for rw in results:
            print(f"  {rw['sha256'][:16]}...  {rw['kind']:<10}  {rw['name']}")
        sys.exit(0)
        
    if args.search_family:
        results = store.search_family(args.search_family)
        if not results:
            print(f"No sample(s) found in family '{args.search_family}'")
            sys.exit(0)
        print(f"Found {len(results)} sample(s) in family '{args.search_family}':\n")
        for rw in results:
            print(f"  {rw['sha256'][:16]}...  {rw['verdict']:<14}  "
                  f"score={rw['score']:.1f}  {rw['name']}")
        sys.exit(0)
    if args.batch:
        if not args.binary_path:
            print("Error: --batch requires a directory path as first argument")
            sys.exit(1)
        if not os.path.isdir(args.binary_path):
            print(f"Error: not a directory: {args.binary_path}")
            sys.exit(1)
        try:
            # Keep old behavior for batch when --max-functions is not
            # explicitly set (default 0 -> pass 1000, batch's previous
            # default). Batch doesn't yet accept --limits; that's a known
            # gap and will be patched when batch.py is reviewed.
            _batch_max_fn = args.max_functions if args.max_functions > 0 else 1000
            summary = run_batch_mode(
                args.binary_path, args.output_dir,
                rules_dir=args.rules,
                max_functions=_batch_max_fn)
            if 'error' in summary:
                print(f"Error: {summary['error']}")
                sys.exit(1)
            st = summary['statistics']
            print("\n" + "=" * 80)
            print("BATCH SUMMARY")
            print("=" * 80)
            print(f"Samples analyzed : {summary['analyzed']}/{summary['total_samples']}")
            print(f"NORMAL           : {st['normal']}")
            print(f"SUSPICIOUS       : {st['suspicious']}")
            print(f"POSSIBLY_INFECTED: {st['possibly_infected']}")
            print(f"LIKELY_MALWARE   : {st['likely_malware']}")
            print(f"PACKED_PROGRAM   : {st['packed']}")
            print(f"With shellcode   : {st['with_shellcode']}")
            print(f"With persistence : {st['with_persistence']}")
            print(f"With injection   : {st['with_injection']}")
            print(f"With decrypts    : {st['with_decrypted_strings']}")
            if summary.get('families'):
                print(f"\nFamily clusters : {len(summary['families'])}")
                for fam in summary['families']:
                    print(f"  - {fam['mutex']}: {', '.join(fam['samples'])}")
            print(f"\nSummary: {args.output_dir}/batch_summary.json")
            print(f"         {args.output_dir}/batch_summary.md")
            sys.exit(0)
        except Exception as e:
            print(f"Error in batch mode: {e}")
            logger.error(f"Batch mode error: {e}")
            traceback.print_exc()
            sys.exit(1)
            
    if not args.binary_path:
        print("Usage: python rpda.py <binary_path> [options]")
        print("       python rpda.py --batch <directory> [options]")
        sys.exit(1)
        
    if not os.path.exists(args.binary_path):
        print(f"Error: file not found: {args.binary_path}")
        sys.exit(1)
        
    try:
        with ReverseEngineerAnalyzer(
                args.binary_path, output_dir=args.output_dir,
                rules_dir=args.rules, signatures_dir=args.signatures_dir,
                limits=args.limits,
                max_functions=args.max_functions) as analyzer:
            # NOTE: do NOT assign analyzer.max_functions here.
            # The analyzer applied the (limits, max_functions) combination
            # in __init__ via apply_limits(), and overriding it would
            # silently discard the --limits profile.
            analyzer.enable_threat_classification = not args.no_threat
            analyzer.enable_playbooks = not args.no_playbooks
            analyzer.enable_auto_decrypt = not args.no_decrypt
            analyzer.auto_decrypt_max = args.decrypt_max
            analyzer.enable_attack_chain = not args.no_attack_chain
            analyzer.include_suppressed = args.include_suppressed
            if args.rules:
                logger.info(f"Custom rules loaded: {analyzer.rules_loaded}")
                logger.info(f"Playbooks available: {len(analyzer._playbooks)}")
            print(f"Starting analysis: {args.binary_path}")
            # 7b. Resolução do modo efetivo
            from .annotations import AnnotationStore
            _anno = AnnotationStore()
            def _resolve_mode(cli_mode, sha):
                if cli_mode and cli_mode != 'auto':
                    return cli_mode
                override = _anno.get_mode_override(sha) if sha else None
                if override in ('malware', 'explore', 'analytic'):
                    return override
                return 'auto'  # analyzer decides later based on verdict if 'auto'
            # At this point sha may not be known — recompute after run_full_analysis
            effective_mode = args.mode  # 'auto' for now
            results = analyzer.run_full_analysis(mode=effective_mode)
            if 'error' not in results:
                results['show_all_data'] = bool(args.show_all_data)
                try:    # embedded payload (AutoIt): extract + analyse the script
                    from .embedded import analyze_embedded
                    _emb = analyze_embedded(args.binary_path)
                    if _emb:
                        results['embedded'] = _emb
                except Exception as _e:
                    logger.debug(f"embedded analysis failed: {_e}")
            if 'error' in results:
                print(f"Error: {results['error']}")
                sys.exit(1)
            sha = ((results.get('re_context') or {}).get('hashes') or {}).get('sha256')
            if not sha:
                # re_context hashes come from the PE parser only; ELF/Mach-O
                # binaries have none. Fall back to hashing the file itself so
                # the report is saved and can be reopened (--show, TUI jobs).
                try:
                    import hashlib
                    _h = hashlib.sha256()
                    with open(args.binary_path, 'rb') as _fh:
                        for _chunk in iter(lambda: _fh.read(1 << 20), b''):
                            _h.update(_chunk)
                    sha = _h.hexdigest()
                    _rc = results.setdefault('re_context', {})
                    if isinstance(_rc, dict):
                        _rc.setdefault('hashes', {})
                        if isinstance(_rc['hashes'], dict):
                            _rc['hashes'].setdefault('sha256', sha)
                except OSError:
                    sha = None
            if effective_mode == 'auto':
                verdict = (results.get('threat_analysis') or {}).get('verdict', 'NORMAL')
                resolved = _resolve_mode('auto', sha)
                if resolved == 'auto':
                    resolved = ('malware'
                                if verdict in ('LIKELY_MALWARE', 'POSSIBLY_INFECTED',
                                               'SUSPICIOUS')
                                else 'explore')
                results = analyzer.reanalyze_for_mode(results, mode=resolved)
                effective_mode = resolved
            if args.dynamic_verify:
                import shlex
                from .dynamic import DynamicConfig
                dcfg = DynamicConfig(
                    sandbox=args.dynamic_sandbox, backend=args.dynamic_backend, allow_unsafe=args.dynamic_unsafe,
                    allow_malware=args.dynamic_allow_malware, assume_yes=args.dynamic_yes,
                    timeout=args.dynamic_timeout, inputs=args.dynamic_input,
                    args=shlex.split(args.dynamic_args),
                    mutations=not args.dynamic_no_mutations,
                    max_scenarios=args.dynamic_max_scenarios,
                    emu_deep=not args.dynamic_no_deep,
                    also_wine=args.dynamic_wine or args.dynamic_wine_gui,
                    wine_gui=args.dynamic_wine_gui,
                    show_all_data=args.show_all_data,
                    docker_image=args.dynamic_image,
                    base_override=int(args.dynamic_base, 16) if args.dynamic_base else None)
                def _ask(msg):
                    try:
                        return input(msg + " [y/N] ").strip().lower() in ("y", "yes", "s", "sim")
                    except EOFError:
                        return False
                analyzer.run_dynamic_verification(results, dcfg, confirm=_ask)
            print("\n" + "=" * 80)
            print(analyzer.generate_detailed_report(results))
            # NEW: launch TUI early (before file saves clutter the screen)
            if args.tui:
                print("\n" + "=" * 80)
                print("LAUNCHING TUI...")
                print("=" * 80)
                try:
                    from .tui import run_tui, is_available
                    if not is_available():
                        print("Error: textual not installed.")
                        print("Install: pip install textual")
                        print("Falling back to text report (already printed above).")
                    else:
                        rc = run_tui(
                            results, analyzer,
                            editor=args.editor,
                            mode=effective_mode,
                        )
                        if rc != 0:
                            print("TUI exited with errors; continuing with file saves.")
                except Exception as e:
                    logger.warning(f"TUI launch failed: {e}")
                    print(f"TUI failed: {e}; continuing with file saves.")
            # 7c. Post-report mode-toggle prompt.
            # Two directions:
            #   - high score / malware verdict, still in malware mode
            #     -> offer to switch to 'explore' (analyst view)
            #   - low score / NORMAL verdict, but heavy framework
            #     -> offer to switch to 'malware' (attacker view, START HERE)
            score = (results.get('threat_analysis') or {}).get('score', 0)
            framework_count = (
                (results.get('framework_summary') or {})
                .get('counts', {})
                .get('framework', 0)
            )
            verdict = (results.get('threat_analysis') or {}).get(
                'verdict', 'NORMAL')
            prompt_for_explore = (
                score > 70 and effective_mode in ('auto', 'malware'))
            prompt_for_malware = (
                score < 20
                and verdict == 'NORMAL'
                and framework_count > 50
                and effective_mode in ('auto', 'explore'))
            answer = ''
            target_mode: Optional[str] = None
            if prompt_for_explore:
                try:
                    answer = input(
                        f"\nScore {score:.1f} suggests malware. "
                        f"Re-run in 'explore' mode for analyst view "
                        f"(entry chain + capabilities, no attack narrative)? [y/N] ")
                except (EOFError, KeyboardInterrupt):
                    answer = ''
                if answer.strip().lower() in ('y', 'yes'):
                    target_mode = 'explore'
            elif prompt_for_malware:
                try:
                    answer = input(
                        f"\nVerdict NORMAL but {framework_count} framework "
                        f"function(s) detected. Re-run in 'malware' mode "
                        f"for attacker view (START HERE, attack chain)? [y/N] ")
                except (EOFError, KeyboardInterrupt):
                    answer = ''
                if answer.strip().lower() in ('y', 'yes'):
                    target_mode = 'malware'
            if target_mode:
                if sha:
                    _anno.set_mode_override(sha, target_mode)
                results = analyzer.reanalyze_for_mode(results, mode=target_mode)
                effective_mode = target_mode
                print("\n" + "=" * 80)
                print(analyzer.generate_detailed_report(results))
                if args.tui:
                    try:
                        from .tui import run_tui, is_available
                        if is_available():
                            run_tui(
                                results, analyzer,
                                editor=args.editor,
                                mode=effective_mode,
                            )
                    except Exception as e:
                        logger.warning(f"TUI re-launch failed: {e}")
            # Versioned output: one folder per (binary, sha256), numbered runs inside
            binary_name = (results.get('binary_info') or {}).get('name', 'binary')
            if sha:
                run_dir = analyzer._run_subdir(binary_name, sha)
                analyzer.output_dir = run_dir
                json_path, txt_path, resume_path = analyzer._next_run_paths(
                    tag=args.run_tag)
                jf = analyzer.save_analysis_results(results, 'json', path=json_path)
                tf = analyzer.save_analysis_results(results, 'txt', path=txt_path)
                rf = analyzer.generate_resume_file(results, path=resume_path)
            else:
                jf = analyzer.save_analysis_results(results, 'json')
                tf = analyzer.save_analysis_results(results, 'txt')
                rf = analyzer.generate_resume_file(results)
            print(f"\nFiles saved:")
            print(f"  JSON  : {jf}")
            print(f"  TXT   : {tf}")
            print(f"  RESUME: {rf}")
            # Salvamento automático por defeito (a menos que --no-save seja passado)
            if not args.no_save:
                try:
                    from .storage import ReportStore
                    if store is None:
                        store = ReportStore(args.db_dir)
                    if sha:
                        store.save(
                            sha, results,
                            name=binary_name,
                            path=args.binary_path)
                        print(f"\nSaved to DB ({store.db_path}): {sha}")
                    else:
                        print("\nWarning: could not compute SHA256; not saved")
                        print("  (use --no-save to silence)")
                except Exception as e:
                    print(f"\nSave failed: {e}")
            if args.ghidra:
                print("\n" + "=" * 80)
                print("GHIDRA EXPORT")
                print("=" * 80)
                ghidra_path = analyzer._export_ghidra_script(results)
                print(f"Ghidra script: {ghidra_path}")
                print("Load in Ghidra via: Window > Script Manager > Run Script")
            if args.emulate:
                print("\n" + "=" * 80)
                print("ESIL EMULATION")
                print("=" * 80)
                reg_setup = {}
                if args.emulate_arg:
                    for pair in args.emulate_arg:
                        if '=' in pair:
                            k, v = pair.split('=', 1)
                            reg_setup[k.strip()] = v.strip()
                mem_setup = {}
                if args.emulate_mem:
                    for pair in args.emulate_mem:
                        if '=' in pair:
                            k, v = pair.split('=', 1)
                            mem_setup[k.strip()] = v.strip()
                emu = analyzer._emulate_function(
                    args.emulate,
                    register_setup=reg_setup or None,
                    memory_setup=mem_setup or None,
                    max_steps=args.emulate_steps,
                    dump_at=args.emulate_dump,
                )
                if emu.get('success'):
                    print(f"Emulation of {args.emulate}: OK")
                    interesting = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi',
                                   'rip', 'rsp', 'rbp', 'eax', 'ebx', 'ecx',
                                   'edx', 'eip', 'esp', 'ebp')
                    for reg in interesting:
                        if reg in emu['registers']:
                            print(f"  {reg} = {emu['registers'][reg]}")
                    if emu.get('memory_dump'):
                        print(f"  memory[{args.emulate_dump}] = {emu['memory_dump']}")
                else:
                    print(f"Emulation failed: {emu.get('error')}")
            if args.gen_harnesses:
                print("\n" + "=" * 80)
                print("FUZZ HARNESS GENERATION")
                print("=" * 80)
                harnesses = analyzer._generate_fuzz_harnesses(
                    results, min_conf=args.harness_min_conf)
                if harnesses:
                    for h in harnesses:
                        print(f"  {h}")
                    print(f"\nTotal: {len(harnesses)} harness(es) in "
                          f"{analyzer.output_dir / 'harnesses'}/")
                else:
                    print("  No harness generated.")
            if args.compare:
                print("\n" + "=" * 80)
                print("DELTA ANALYSIS")
                print("=" * 80)
                delta = analyzer.compare_analyses(args.compare, results)
                s = delta['summary']
                print(f"Baseline  : {s['baseline_total']}")
                print(f"Current   : {s['current_total']}")
                print(f"New       : {s['new']}")
                print(f"Fixed     : {s['fixed']}")
                print(f"Unchanged : {s['unchanged']}")
                if delta['new']:
                    print("\nNEW FINDINGS:")
                    for v in delta['new'][:20]:
                        print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
                if delta['fixed']:
                    print("\nFIXED FINDINGS:")
                    for v in delta['fixed'][:20]:
                        print(f"  [{v['severity']:.1f}] {v['type']} — {v['function']}")
                delta_path = analyzer.output_dir / f"delta_{time.strftime('%Y%m%d_%H%M%S')}.json"
                delta_path.write_text(
                    json.dumps(delta, ensure_ascii=False, indent=2, default=str),
                    encoding='utf-8')
                print(f"\nDelta saved: {delta_path}")
            if args.llm:
                print("\n" + "=" * 80)
                print("LLM VERIFICATION")
                print("=" * 80)
                try:
                    from llm_verify import LLMVerifier
                except ImportError:
                    print("Error: llm_verify.py not found in current directory.")
                    sys.exit(1)
                verifier = LLMVerifier(
                    base_url=args.llm_url,
                    api_key=args.llm_api_key,
                    model=args.llm_model,
                    timeout=args.llm_timeout,
                    max_code_lines=args.llm_max_lines,
                    top_n=args.llm_top,
                    output_dir=str(analyzer.output_dir),
                    analyzer=analyzer,
                    use_tools=not args.llm_no_tools,
                    max_tool_rounds=args.llm_tool_rounds,
                    verbose=args.llm_verbose,
                    stream=args.llm_stream,
                    audit=args.llm_audit,
                    audit_only=args.llm_audit_only,
                )
                verifier.run_from_dict(
                    results,
                    out_json="verified.json",
                    out_txt="resume_verified.txt",
                )
                print(f"\nVerification completed:")
                print(f"  Verdicts: {analyzer.output_dir / 'verified.json'}")
                print(f"  Summary : {analyzer.output_dir / 'resume_verified.txt'}")
            if args.gen_yara:
                print("\n" + "=" * 80)
                print("YARA RULE GENERATION")
                print("=" * 80)
                yara_text = analyzer._generate_yara_rule(results, name=args.yara_name)
                safe = re.sub(r'[^A-Za-z0-9_]', '_',
                              (results.get('binary_info') or {}).get('name', 'unknown'))
                yara_path = analyzer.output_dir / f"{safe}.yar"
                yara_path.write_text(yara_text, encoding='utf-8')
                print(yara_text)
                print(f"Rule saved: {yara_path}")
            if args.explain:
                from .explain import generate_explanation
                print("\n" + "=" * 80)
                print("EXPLAINED VERDICT")
                print("=" * 80)
                print(generate_explanation(results, analyzer))
            print("\nAnalysis completed!")
    except Exception as e:
        print(f"Error: {e}")
        logger.error(f"Error: {e}")
        traceback.print_exc()
        sys.exit(1)

