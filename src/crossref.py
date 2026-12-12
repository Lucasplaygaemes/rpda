"""Cross-reference of what each evidence source says per capability family:
  static imports  x  embedded-script behaviours  x  emulation  x  Wine execution.

Pure functions over the results dict. A source that did not run shows '-' (not 0), because
'not observed' is only meaningful for a source that actually executed something.
"""
from typing import Dict, List, Optional


def _identity(results: Dict) -> Dict:
    return ((results.get("re_context") or {}).get("program_identity") or {})


def _dyn_families(blk: Optional[Dict]) -> Optional[Dict[str, Dict]]:
    if not blk or not blk.get("api_calls"):
        return None         # a source that recorded nothing is "no data", not "observed 0"
    cc = blk.get("cross_check") or {}
    if not cc.get("families") and blk.get("status") not in (None, "DONE"):
        return None
    return {f["family"]: f for f in cc.get("families", [])}


def build(results: Dict) -> Optional[Dict]:
    """Rows per family, or None when there is nothing to cross (static alone is not a cross)."""
    caps = _identity(results).get("capability_evidence") or {}
    dyn = results.get("dynamic") or {}
    emu = _dyn_families(dyn.get("emulation"))
    wine = _dyn_families(dyn.get("wine"))
    emb = results.get("embedded") or {}
    script = (emb.get("script_full") or emb.get("script")) if emb else None
    if not (emu is not None or wine is not None or script):
        return None
    script_fams: Dict[str, List[str]] = {}
    for b in (script or {}).get("behaviors", []):
        for fam in b.get("families", []):
            script_fams.setdefault(fam, []).append(b["id"])
    fams = sorted(set(caps) | set(script_fams) | set(emu or {}) | set(wine or {}))
    rows = []
    for fam in fams:
        def cell(src):
            if src is None:
                return None
            f = src.get(fam)
            if not f:
                return {"observed": [], "imported": 0, "missing": []}
            return {"observed": f["observed"], "imported": f["imported"], "missing": f["missing"]}
        rows.append({"family": fam, "static": len(caps.get(fam, [])), "script": script_fams.get(fam, []),
                     "emulation": cell(emu), "wine": cell(wine)})
    insights = []
    for r in rows:
        if not r["script"]:
            continue
        seen = [name for name in ("emulation", "wine")
                if r[name] is not None and r[name]["observed"]]
        ran = [name for name in ("emulation", "wine") if r[name] is not None]
        if ran and not seen:
            insights.append(f"{r['family']}: script shows {', '.join(r['script'])} but "
                            f"{' and '.join(ran)} did not observe it (not reached, or blocked)")
        elif seen:
            insights.append(f"{r['family']}: script behaviour ({', '.join(r['script'])}) "
                            f"corroborated by {' and '.join(seen)}")
    interp = bool(emb)
    return {"rows": rows, "insights": insights, "interpreter": interp,
            "sources": {"static": bool(caps), "script": bool(script),
                        "emulation": emu is not None, "wine": wine is not None}}


def _cell(c: Optional[Dict]) -> str:
    if c is None:
        return "-"
    if not c["imported"]:
        return "0"
    return f"{len(c['observed'])}/{c['imported']}"


def render_text(results: Dict) -> List[str]:
    x = build(results)
    if not x:
        return []
    full = bool(results.get("show_all_data"))
    srcs = [k for k, v in x["sources"].items() if v]
    r = ["", "  CROSS-REFERENCE (static imports x embedded script x emulation x wine):",
         f"    sources available: {', '.join(srcs)}",
         f"    {'family':<14}{'static':>7}  {'script':<26}{'emulation':>10}{'wine':>8}"]
    for row in x["rows"]:
        r.append(f"    {row['family']:<14}{row['static']:>7}  {','.join(row['script'])[:25] or '-':<26}"
                 f"{_cell(row['emulation']):>10}{_cell(row['wine']):>8}")
        if full:
            for name in ("emulation", "wine"):
                c = row[name]
                if c and (c["observed"] or c["missing"]):
                    if c["observed"]:
                        r.append(f"        {name} observed : {', '.join(c['observed'])}")
                    if c["missing"]:
                        r.append(f"        {name} missing  : {', '.join(c['missing'])}")
    for i in x["insights"]:
        r.append(f"    -> {i}")
    r.append("    legend: static = imported APIs in the family; emulation/wine = imported APIs observed / imported;")
    r.append("            '-' = that source did not run; 0 observed != absent (coverage-limited).")
    if x["interpreter"]:
        r.append("    note: for interpreter-based programs (AutoIt) static imports describe the interpreter;")
        r.append("          weigh the script column and the dynamic columns instead.")
    return r


def render_markdown(results: Dict) -> List[str]:
    x = build(results)
    if not x:
        return []
    full = bool(results.get("show_all_data"))
    md = ["", "### Cross-reference (static x script x emulation x wine)", "",
          "| Family | Static imports | Script behaviours | Emulation | Wine |", "|---|---|---|---|---|"]
    for row in x["rows"]:
        md.append(f"| {row['family']} | {row['static']} | {', '.join(row['script']) or '-'} | "
                  f"{_cell(row['emulation'])} | {_cell(row['wine'])} |")
    if full:
        for row in x["rows"]:
            for name in ("emulation", "wine"):
                c = row[name]
                if c and (c["observed"] or c["missing"]):
                    md.append(f"- **{row['family']} / {name}**: observed "
                              f"{', '.join(c['observed']) or '-'}; missing {', '.join(c['missing']) or '-'}")
    for i in x["insights"]:
        md.append(f"- {i}")
    md += ["", "*`-` = that source did not run. 0 observed does not mean absent (coverage-limited).*"]
    if x["interpreter"]:
        md.append("> For interpreter-based programs (AutoIt) static imports describe the interpreter; "
                  "weigh the script and dynamic columns instead.")
    return md
