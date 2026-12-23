"""Dedicated 'VULNERABILITY ASSESSMENT' section: what was found statically,
HOW it was verified (valgrind / emulation / not run), isolation used, and a
per-finding verdict. Works on dataclasses or dicts. Pure functions."""
from collections import Counter
from typing import Any, Dict, List

STATUS_HELP = {
    "CONFIRMED": "runtime evidence confirms the finding",
    "ERROR_OTHER": "runtime error inside the function, different kind",
    "REACHED_CLEAN": "suspect call executed, nothing observed (weak)",
    "FUNCTION_REACHED": "function ran, suspect call not proven",
    "NOT_REACHED": "not exercised by the inputs used",
    "NOT_RUN": "verification did not run",
    "UNSUPPORTED": "format/platform not supported",
}


def _g(o: Any, k: str, d=None):
    return o.get(k, d) if isinstance(o, dict) else getattr(o, k, d)


def _type_name(v) -> str:
    t = _g(v, "type", "")
    if isinstance(t, dict):
        t = t.get("value") or t.get("name")
    return getattr(t, "value", None) or str(t)


def method_label(dyn: Dict) -> str:
    if not dyn:
        return "Static analysis only (dynamic verification not requested)"
    b = dyn.get("backend")
    if dyn.get("status") not in ("DONE",):
        return f"Dynamic verification NOT performed ({dyn.get('reason') or dyn.get('status')})"
    if b == "emulate":
        return "Dynamic verification by EMULATION (Speakeasy/Unicorn) - sample not executed natively"
    if b == "mono" and dyn.get("inconclusive"):
        return "INCONCLUSIVE: the .NET program failed at startup under Mono; nothing can be concluded from this run"
    if b == "mono":
        return "Dynamic observation by REAL EXECUTION under sandboxed Mono (.NET method trace, experimental)"
    if b == "wine":
        return "Dynamic verification by REAL EXECUTION under sandboxed Wine (API trace via +relay)"
    return "Dynamic verification by EXECUTION under Valgrind (callgrind coverage + memcheck errors)"


def build(results: Dict) -> Dict:
    dyn = results.get("dynamic") or {}
    rows: List[Dict] = []
    suppressed = 0
    for f in results.get("functions") or []:
        for v in _g(f, "vulnerabilities", []) or []:
            if _g(v, "suppressed_by"):
                suppressed += 1
                continue
            rows.append({
                "function": _g(f, "name", "?"), "address": _g(f, "address", "?"),
                "type": _type_name(v), "severity": float(_g(v, "severity", 0) or 0),
                "confidence": float(_g(v, "confidence", 0) or 0),
                "line": _g(v, "line_number", 0), "code": (_g(v, "line_content", "") or "").strip(),
                "status": _g(v, "dynamic_status") or "NOT_RUN" if dyn else "STATIC_ONLY",
                "triage": _g(v, "triage"), "evidence": list(_g(v, "dynamic_evidence", []) or []),
                "taint": _g(v, "taint_flow"),
            })
    rows.sort(key=lambda r: (r["triage"] or "T9", -r["severity"]))
    return {"dyn": dyn, "rows": rows, "suppressed": suppressed,
            "by_type": dict(Counter(r["type"] for r in rows)),
            "by_status": dict(Counter(r["status"] for r in rows))}


def header_facts(a: Dict) -> List[tuple]:
    dyn = a["dyn"]
    facts = [("Static findings", f"{len(a['rows'])} live, {a['suppressed']} suppressed"),
             ("Verification", method_label(dyn))]
    if not dyn:
        return facts
    facts.append(("Backend", {"emulate": "emulation (speakeasy)", "valgrind": "valgrind", "wine": "wine (sandboxed)",
                              "none": "none"}.get(dyn.get("backend"), str(dyn.get("backend")))))
    if dyn.get("backend") in ("emulate", "wine"):
        facts.append(("Isolation", dyn.get("isolation") or "emulated"))
        if dyn.get("backend") == "emulate" and (dyn.get("wine") or {}).get("status") == "DONE":
            facts.append(("Also ran", "Wine (real execution), see WINE EXECUTION below"))
    else:
        sb = dyn.get("sandbox", "?")
        facts.append(("Sandbox", sb if sb != "none" else "NONE (ran directly on host: --dynamic-unsafe)"))
    if dyn.get("scenarios"):
        facts.append(("Scenarios", ", ".join(dyn["scenarios"])))
    if dyn.get("base") is not None:
        facts.append(("Load base", f"0x{dyn['base']:x}"))
    if dyn.get("reason"):
        facts.append(("Note", dyn["reason"]))
    return facts



def _cap(seq, n, full):
    return list(seq) if full else list(seq)[:n]


def _trace_text(emu: Dict, title: str, full: bool) -> List[str]:
    r = ["", f"  {title}: {emu['api_calls']} API call(s), {emu['entry_points']} entry point(s)"]
    if emu.get("note"):
        r.append(f"    note: {emu['note']}")
    if emu.get("coverage_warning"):
        r.append(f"    !! {emu['coverage_warning']}")
    for d in emu.get("deep_passes", []):
        r.append(f"      deep {d['label']}: " + (f"{d['api_calls']} API call(s)"
                 + (f" [from {d['source']}]" if d.get("source") == "log" else "")
                 + (", faulted" if d.get("fault") else "") if d["ok"] else f"failed ({d['error']})"))
        if d.get("diag"):
            r.append(f"        diag: {d['diag']}")
    cc = emu.get("cross_check") or {}
    if cc.get("families"):
        r.append(f"    STATIC vs DYNAMIC (imported capability APIs seen: "
                 f"{cc['observed_total']}/{cc['imported_total']}):")
        for f in cc["families"]:
            miss = _cap(f["missing"], 5, full)
            r.append(f"      {f['family']:<12} {len(f['observed'])}/{f['imported']} observed"
                     + (f" | NOT observed: {', '.join(miss)}"
                        + ("…" if len(miss) < len(f["missing"]) else "") if f["missing"] else ""))
        if cc.get("resolved_at_runtime"):
            r.append("      resolved at runtime (GetProcAddress): "
                     + ", ".join(_cap(cc["resolved_at_runtime"], 12, full)))
        r.append("      (not observed = not reached by this run, not proof of absence)")
    if emu.get("behaviors"):
        r.append("    SUSPICIOUS BEHAVIOURS (heuristic, review manually):")
        for b in emu["behaviors"]:
            r.append(f"      [{b['severity'].upper()}] {b['id']}: {b['title']}")
            for ev in _cap(b["evidence"], 3, full):
                r.append(f"          {ev}")
    else:
        r.append("    suspicious behaviours: none matched the rules")
    if emu["categories"]:
        r.append("    categories: " + ", ".join(f"{k}={n}" for k, n in sorted(emu["categories"].items())))
    for name, n in _cap(emu["top_apis"], 40, full):
        r.append(f"    {name} x{n}")
    if emu.get("timeline"):
        r.append("    call timeline (execution order):")
        for c in _cap(emu["timeline"], 40, full):
            r.append(f"      {c['pc']:#x} {c['api']}({', '.join(c['args'])})"
                     + (f" -> {c['ret']}" if c.get("ret") else ""))
    if emu.get("events"):
        cnt = ", ".join(f"{k}={n}" for k, n in sorted(emu.get("event_counts", {}).items()))
        r.append(f"    emulator events: {cnt}")
        for e in _cap(emu["events"], 15, full):
            r.append(f"      [{e['kind']}] {e['detail']}")
    for key, items in (emu.get("extras") or {}).items():
        r.append(f"    {key}: {len(items)} record(s)")
        for x in _cap(items, 5, full):
            r.append(f"      {x}")
    for label in ("network", "files", "registry"):
        for x in _cap(emu.get(label, []), 5, full):
            r.append(f"    [{label}] {x}")
    for e in _cap(emu["errors"], 3, full):
        r.append(f"    [emulator fault] {e.get('type')}"
                 + (f" in {e['ep']}" if str(e.get("ep", "")).startswith("call@") else "")
                 + f": {e.get('instr') or '?'}"
                 + (f" (code {e['code']}" + (f", SEH handler {e['handler']}" if e.get('handler') else "") + ")"
                    if e.get("code") else ""))
    if emu["errors"]:
        r.append("    note: faults usually mean the emulator hit something it cannot model (stubbed")
        r.append("          API results, GUI, missing files); coverage ends there. Not a sample bug by itself.")
    return r


def _mono_text(m: Dict, full: bool) -> List[str]:
    r = ["", "  MONO EXECUTION (.NET, real run, sandboxed, experimental):"]
    if m.get("status") != "DONE":
        r.append(f"    not run: {m.get('reason') or m.get('status')}")
        return r
    r.append(f"    isolation: {m.get('isolation')}")
    if m.get("mono_binary"):
        r.append(f"    mono used: {m['mono_binary']}")
    if m.get("inconclusive"):
        r.append("    RESULT: INCONCLUSIVE - the program exited early; absence of findings means nothing here")
    r.append(f"    methods traced: {m.get('methods_total', 0)}; timed out: {m.get('timed_out')}, "
             f"exit: {m.get('exit_code')}")
    for b in m.get("behaviors") or []:
        r.append(f"    [{b['severity']}] {b['title']}: " + "; ".join(b.get("evidence") or []))
    if m.get("dllimports"):
        r.append("    native libs: " + ", ".join(m["dllimports"][: (100 if full else 8)]))
    if m.get("assemblies"):
        r.append("    assemblies: " + ", ".join(m["assemblies"][: (100 if full else 8)]))
    if m.get("top_methods"):
        r.append("    most called methods:")
        for n, c in m["top_methods"][: (200 if full else 10)]:
            r.append(f"      {c:>6} x {n}")
    for n in m.get("notes") or []:
        r.append(f"    note: {n}")
    if m.get("log_path"):
        r.append(f"    raw log: {m['log_path']}")
    return r


def _wine_text(w: Dict, full: bool) -> List[str]:
    r = ["", "  WINE EXECUTION (real run, sandboxed):"]
    if w.get("status") != "DONE":
        r.append(f"    not run: {w.get('reason') or w.get('status')}")
        return r
    st = w.get("stats", {})
    r.append(f"    isolation: {w.get('isolation')}")
    r.append(f"    relay calls: {st.get('total_calls', 0)} total, {st.get('sample_calls', 0)} issued by the sample"
             f" ({st.get('threads', 0)} thread(s)); timed out: {w.get('timed_out')}, exit: {w.get('exit_code')}")
    if w.get("wine_binary"):
        r.append(f"    wine used: {w['wine_binary']}")
    if w.get("gui"):
        r.append("    mode: INTERACTIVE (nested X server window; the trace covers what you did)")
    if w.get("wine_broken"):
        r.append("    !! WINE IS BROKEN ON THIS MACHINE: the results below are NOT about the sample")
    for n in w.get("notes", []):
        r.append(f"    !! {n}")
    mc = w.get("message_counts") or {}
    if mc:
        r.append("    wine messages: " + ", ".join(f"{k} x{n}" for k, n in sorted(mc.items())))
        for m in _cap(w.get("messages", []), 5, full):
            r.append(f"      {m}")
    if w.get("boot_tail"):
        r.append("    prefix init (wineboot) output:")
        for l in w["boot_tail"]:
            r.append(f"      {l}")
    if w.get("log_tail"):
        r.append("    log tail:")
        for l in w["log_tail"]:
            r.append(f"      {l}")
    if w.get("log_path"):
        r.append(f"    raw log (first 20 MB): {w['log_path']}")
    r += _trace_text(w, "Wine trace", full)
    return r


def _trace_md(emu: Dict, title: str, full: bool) -> List[str]:
    md = ["", f"### {title}",
          f"{emu['api_calls']} API call(s) across {emu['entry_points']} entry point(s)."]
    if emu.get("note"):
        md.append(f"- *Note*: {emu['note']}")
    if emu.get("coverage_warning"):
        md += ["", f"> **Warning**: {emu['coverage_warning']}"]
    for d in emu.get("deep_passes", []):
        md.append(f"  - deep `{d['label']}`: " + (f"{d['api_calls']} API call(s)"
                  + (", faulted" if d.get("fault") else "") if d["ok"] else f"failed ({d['error']})"))
    cc = emu.get("cross_check") or {}
    if cc.get("families"):
        md += ["", f"**Static vs dynamic** - imported capability APIs observed: "
                   f"{cc['observed_total']}/{cc['imported_total']}", "",
               "| Family | Observed | Not observed |", "|---|---|---|"]
        for f in cc["families"]:
            md.append(f"| {f['family']} | {len(f['observed'])}/{f['imported']} | "
                      f"{', '.join(_cap(f['missing'], 6, full)) or '-'} |")
        if cc.get("resolved_at_runtime"):
            md += ["", "Resolved at runtime (GetProcAddress): "
                   + ", ".join(f"`{x}`" for x in _cap(cc["resolved_at_runtime"], 12, full))]
        md += ["", "*Not observed = not reached by this run, not proof of absence.*", ""]
    if emu.get("behaviors"):
        md += ["", "**Suspicious behaviours** *(heuristic rules; review manually)*", "",
               "| Severity | Behaviour | Evidence |", "|---|---|---|"]
        for b in emu["behaviors"]:
            ev = "<br>".join(f"`{x[:110]}`".replace("|", "/") for x in _cap(b["evidence"], 3, full))
            md.append(f"| {b['severity'].upper()} | **{b['id']}** {b['title']} | {ev} |")
        md.append("")
    else:
        md.append("- **Suspicious behaviours**: none matched the rules")
    if emu["categories"]:
        md.append("- **Categories**: " + ", ".join(f"{k} {n}" for k, n in sorted(emu["categories"].items())))
    md.append("- **APIs**: " + ", ".join(f"`{n}` x{c}" for n, c in _cap(emu["top_apis"], 40, full)))
    if emu.get("timeline"):
        md += ["", "**Call timeline (execution order)**", "", "| PC | API | Args | Return |", "|---|---|---|---|"]
        for c in _cap(emu["timeline"], 40, full):
            md.append(f"| `{c['pc']:#x}` | `{c['api']}` | {'; '.join(c['args'])[:(400 if full else 90)].replace('|', '/')} | "
                      f"{c.get('ret') or ''} |")
        md.append("")
    if emu.get("events"):
        cnt = ", ".join(f"{k} {n}" for k, n in sorted(emu.get("event_counts", {}).items()))
        md.append(f"- **Emulator events**: {cnt}")
        for e in _cap(emu["events"], 15, full):
            md.append(f"  - `{e['kind']}`: {e['detail']}")
    for key, items in (emu.get("extras") or {}).items():
        md.append(f"- **{key}** ({len(items)}): " + "; ".join(f"`{x}`" for x in _cap(items, 5, full)))
    for label in ("network", "files", "registry"):
        if emu.get(label):
            md.append(f"- **{label.capitalize()}**: " + "; ".join(f"`{x}`" for x in _cap(emu[label], 5, full)))
    for e in _cap(emu["errors"], 3, full):
        md.append(f"- *emulator fault*: {e.get('type')} `{e.get('instr') or '?'}`"
                  + (f" (code {e['code']})" if e.get("code") else ""))
    if emu["errors"]:
        md.append("- *Note*: a fault usually means the emulator hit something it cannot model "
                  "(stubbed API results, GUI, missing files); coverage ends there. Not a sample bug by itself.")
    return md


def _wine_md(w: Dict, full: bool) -> List[str]:
    md = ["", "### Wine execution (real run, sandboxed)"]
    if w.get("status") != "DONE":
        return md + [f"*Not run*: {w.get('reason') or w.get('status')}"]
    st = w.get("stats", {})
    md.append(f"- **Isolation**: {w.get('isolation')}")
    md.append(f"- **Relay calls**: {st.get('total_calls', 0)} total, {st.get('sample_calls', 0)} issued by the sample; "
              f"timed out: {w.get('timed_out')}, exit: {w.get('exit_code')}")
    for n in w.get("notes", []):
        md.append(f"> **Warning**: {n}")
    mc = w.get("message_counts") or {}
    if mc:
        md.append("- **Wine messages**: " + ", ".join(f"`{k}` x{n}" for k, n in sorted(mc.items())))
    if w.get("boot_tail"):
        md += ["- **Prefix init output**:"] + [f"  - `{l}`" for l in w["boot_tail"]]
    if w.get("log_tail"):
        md += ["- **Log tail**:"] + [f"  - `{l}`" for l in w["log_tail"]]
    if w.get("log_path"):
        md.append(f"- **Raw log**: `{w['log_path']}`")
    return md + _trace_md(w, "Wine trace", full)


def render_text(results: Dict) -> List[str]:
    a = build(results)
    r = ["VULNERABILITY ASSESSMENT:", "-" * 60]
    for k, v in header_facts(a):
        r.append(f"  {k:<16}: {v}")
    if a["by_type"]:
        r.append("  By type         : " + ", ".join(f"{k} x{n}" for k, n in sorted(a["by_type"].items())))
    if a["dyn"] and a["by_status"]:
        r.append("  By result       : " + ", ".join(f"{k}={n}" for k, n in sorted(a["by_status"].items())))
    r.append("")
    for i, row in enumerate(a["rows"][:60], 1):
        r.append(f"  {i:>2}. [{row['severity']:.1f}] {row['type']}  conf {row['confidence']:.2f}"
                 f"  {row['function']} @ {row['address']}")
        if a["dyn"]:
            r.append(f"        result : {row['status']}"
                     + (f"  [{row['triage']}]" if row["triage"] else ""))
            for e in row["evidence"][:2]:
                r.append(f"        why    : {e}")
        r.append(f"        static : line {row['line']}: {row['code'][:100]}")
    if len(a["rows"]) > 60:
        r.append(f"  ... {len(a['rows']) - 60} more finding(s)")
    full = bool(results.get("show_all_data"))
    if a["dyn"] and a["dyn"].get("emulation"):
        r += _trace_text(a["dyn"]["emulation"], "Emulation", full)
    if a["dyn"] and a["dyn"].get("wine"):
        r += _wine_text(a["dyn"]["wine"], full)
    if a["dyn"] and a["dyn"].get("mono"):
        r += _mono_text(a["dyn"]["mono"], full)
    from . import crossref
    r += crossref.render_text(results)
    if a["dyn"]:
        for u in a["dyn"].get("unattributed", [])[:15]:
            r.append(f"  [unattributed runtime error] {u['kind']}: {u['what']} "
                     f"(fn={u.get('fn') or '?'}, scenario={u['scenario']})")
        r.append("")
        r.append("  Reading guide: CONFIRMED = runtime evidence. REACHED_CLEAN / NOT_REACHED are")
        r.append("  coverage facts for the inputs used, not proof of safety. The static threat")
        r.append("  score is never changed by dynamic results.")
    r.append("")
    return r


def render_markdown(results: Dict) -> List[str]:
    a = build(results)
    md = ["## Vulnerability assessment", ""]
    for k, v in header_facts(a):
        md.append(f"- **{k}**: {v}")
    if a["by_type"]:
        md.append("- **By type**: " + ", ".join(f"`{k}` x{n}" for k, n in sorted(a["by_type"].items())))
    if a["dyn"] and a["by_status"]:
        md.append("- **By result**: " + ", ".join(f"**{k}** {n}" for k, n in sorted(a["by_status"].items())))
    md.append("")
    if a["rows"]:
        md.append("| # | Sev | Type | Function | Result | Why |")
        md.append("|---|-----|------|----------|--------|-----|")
        for i, row in enumerate(a["rows"][:60], 1):
            why = (row["evidence"][0] if row["evidence"] else row["code"][:60]).replace("|", "\\|")
            md.append(f"| {i} | {row['severity']:.1f} | {row['type']} | "
                      f"`{row['function'][:40]}` | {row['status']} | {why[:110]} |")
    else:
        md.append("*No live findings.*")
    full = bool(results.get("show_all_data"))
    if a["dyn"] and a["dyn"].get("emulation"):
        md += _trace_md(a["dyn"]["emulation"], "Emulation behaviour", full)
    if a["dyn"] and a["dyn"].get("wine"):
        md += _wine_md(a["dyn"]["wine"], full)
    from . import crossref
    md += crossref.render_markdown(results)
    if a["dyn"] and a["dyn"].get("unattributed"):
        md += ["", "### Runtime errors not tied to a finding"]
        for u in a["dyn"]["unattributed"][:15]:
            md.append(f"- `{u['kind']}`: {u['what']} (fn `{u.get('fn') or '?'}`, {u['scenario']})")
    if a["dyn"]:
        md += ["", "> **CONFIRMED** = runtime evidence. **REACHED_CLEAN** / **NOT_REACHED** are coverage "
               "facts for the inputs used, not proof of safety. Static score is never changed."]
        md += ["", "| State | Meaning |", "|---|---|"] + [f"| {k} | {v} |" for k, v in STATUS_HELP.items()]
    return md
