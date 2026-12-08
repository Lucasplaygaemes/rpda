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
    facts.append(("Backend", {"emulate": "emulation (speakeasy)", "valgrind": "valgrind",
                              "none": "none"}.get(dyn.get("backend"), str(dyn.get("backend")))))
    if dyn.get("backend") == "emulate":
        facts.append(("Isolation", dyn.get("isolation") or "emulated"))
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
    emu = a["dyn"].get("emulation") if a["dyn"] else None
    if emu:
        r.append("")
        r.append(f"  Emulation: {emu['api_calls']} API call(s), {emu['entry_points']} entry point(s)")
        if emu.get("note"):
            r.append(f"    note: {emu['note']}")
        if emu["categories"]:
            r.append("    categories: " + ", ".join(f"{k}={n}" for k, n in sorted(emu["categories"].items())))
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
            r.append(f"    STATIC vs DYNAMIC (imported capability APIs seen in emulation: "
                     f"{cc['observed_total']}/{cc['imported_total']}):")
            for f in cc["families"]:
                n = len(f["observed"])
                r.append(f"      {f['family']:<12} {n}/{f['imported']} observed"
                         + (f" | NOT observed: {', '.join(f['missing'][:5])}"
                            + ("…" if len(f["missing"]) > 5 else "") if f["missing"] else ""))
            if cc.get("resolved_at_runtime"):
                r.append("      resolved at runtime (GetProcAddress): " + ", ".join(cc["resolved_at_runtime"][:12]))
            r.append("      (not observed = not reached by this emulation, not proof of absence)")
        if emu.get("behaviors"):
            r.append("    SUSPICIOUS BEHAVIOURS (heuristic, review manually):")
            for b in emu["behaviors"]:
                r.append(f"      [{b['severity'].upper()}] {b['id']}: {b['title']}")
                for ev in b["evidence"][:3]:
                    r.append(f"          {ev}")
        else:
            r.append("    suspicious behaviours: none matched the rules")
        for name, n in emu["top_apis"][:40]:
            r.append(f"    {name} x{n}")
        if emu.get("timeline"):
            r.append("    call timeline (execution order):")
            for c in emu["timeline"][:40]:
                r.append(f"      {c['pc']:#x} {c['api']}({', '.join(c['args'])})"
                         + (f" -> {c['ret']}" if c.get("ret") else ""))
        if emu.get("events"):
            cnt = ", ".join(f"{k}={n}" for k, n in sorted(emu.get("event_counts", {}).items()))
            r.append(f"    emulator events: {cnt}")
            for e in emu["events"][:15]:
                r.append(f"      [{e['kind']}] {e['detail']}")
        for key, items in (emu.get("extras") or {}).items():
            r.append(f"    {key}: {len(items)} record(s)")
            for x in items[:5]:
                r.append(f"      {x}")
        for label in ("network", "files", "registry"):
            for x in emu.get(label, [])[:5]:
                r.append(f"    [{label}] {x}")
        for e in emu["errors"][:3]:
            r.append(f"    [emulator fault] {e.get('type')}: {e.get('instr') or '?'}"
                     + (f" (code {e['code']}" + (f", SEH handler {e['handler']}" if e.get('handler') else "") + ")"
                        if e.get("code") else ""))
        if emu["errors"]:
            r.append("    note: faults usually mean the emulator hit something it cannot model (stubbed")
            r.append("          API results, GUI, missing files); coverage ends there. Not a sample bug by itself.")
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
    emu = a["dyn"].get("emulation") if a["dyn"] else None
    if emu:
        md += ["", "### Emulation behaviour",
               f"{emu['api_calls']} API call(s) across {emu['entry_points']} entry point(s)."]
        if emu.get("note"):
            md.append(f"- *Note*: {emu['note']}")
        if emu["categories"]:
            md.append("- **Categories**: " + ", ".join(f"{k} {n}" for k, n in sorted(emu["categories"].items())))
        if emu.get("coverage_warning"):
            md += ["", f"> **Warning**: {emu['coverage_warning']}"]
        for d in emu.get("deep_passes", []):
            md.append(f"  - deep `{d['label']}`: " + (f"{d['api_calls']} API call(s)"
                      + (", faulted" if d.get("fault") else "") if d["ok"] else f"failed ({d['error']})"))
        cc = emu.get("cross_check") or {}
        if cc.get("families"):
            md += ["", f"**Static vs dynamic** — imported capability APIs observed in emulation: "
                       f"{cc['observed_total']}/{cc['imported_total']}", "",
                   "| Family | Observed | Not observed |", "|---|---|---|"]
            for f in cc["families"]:
                md.append(f"| {f['family']} | {len(f['observed'])}/{f['imported']} | "
                          f"{', '.join(f['missing'][:6]) or '—'} |")
            if cc.get("resolved_at_runtime"):
                md.append("")
                md.append("Resolved at runtime (GetProcAddress): " + ", ".join(f"`{x}`" for x in cc["resolved_at_runtime"][:12]))
            md += ["", "*Not observed = not reached by this emulation, not proof of absence.*", ""]
        if emu.get("behaviors"):
            md += ["", "**Suspicious behaviours** *(heuristic rules; review manually)*", "",
                   "| Severity | Behaviour | Evidence |", "|---|---|---|"]
            for b in emu["behaviors"]:
                ev = "<br>".join(f"`{x[:110]}`".replace("|", "/") for x in b["evidence"][:3])
                md.append(f"| {b['severity'].upper()} | **{b['id']}** {b['title']} | {ev} |")
            md.append("")
        else:
            md.append("- **Suspicious behaviours**: none matched the rules")
        md.append("- **APIs**: " + ", ".join(f"`{n}` x{c}" for n, c in emu["top_apis"][:40]))
        if emu.get("timeline"):
            md += ["", "**Call timeline (execution order)**", "", "| PC | API | Args | Return |", "|---|---|---|---|"]
            for c in emu["timeline"][:40]:
                md.append(f"| `{c['pc']:#x}` | `{c['api']}` | {'; '.join(c['args'])[:90].replace('|', '/')} | "
                          f"{c.get('ret') or ''} |")
            md.append("")
        if emu.get("events"):
            cnt = ", ".join(f"{k} {n}" for k, n in sorted(emu.get("event_counts", {}).items()))
            md.append(f"- **Emulator events**: {cnt}")
            for e in emu["events"][:15]:
                md.append(f"  - `{e['kind']}`: {e['detail']}")
        for key, items in (emu.get("extras") or {}).items():
            md.append(f"- **{key}** ({len(items)}): " + "; ".join(f"`{x}`" for x in items[:5]))
        for label in ("network", "files", "registry"):
            if emu.get(label):
                md.append(f"- **{label.capitalize()}**: " + "; ".join(f"`{x}`" for x in emu[label][:5]))
        for e in emu["errors"][:3]:
            md.append(f"- *emulator fault*: {e.get('type')} `{e.get('instr') or '?'}`"
                      + (f" (code {e['code']})" if e.get("code") else ""))
        if emu["errors"]:
            md.append("- *Note*: a fault usually means the emulator hit something it cannot model "
                      "(stubbed API results, GUI, missing files); coverage ends there. Not a sample bug by itself.")
    if a["dyn"] and a["dyn"].get("unattributed"):
        md += ["", "### Runtime errors not tied to a finding"]
        for u in a["dyn"]["unattributed"][:15]:
            md.append(f"- `{u['kind']}`: {u['what']} (fn `{u.get('fn') or '?'}`, {u['scenario']})")
    if a["dyn"]:
        md += ["", "> **CONFIRMED** = runtime evidence. **REACHED_CLEAN** / **NOT_REACHED** are coverage "
               "facts for the inputs used, not proof of safety. Static score is never changed."]
        md += ["", "| State | Meaning |", "|---|---|"] + [f"| {k} | {v} |" for k, v in STATUS_HELP.items()]
    return md
