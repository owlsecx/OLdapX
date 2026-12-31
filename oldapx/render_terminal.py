from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Optional

from .colour_design_system import C, color
from .config import CONFIG
from .file_helpers import short
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label, sev_rank
from .rule_catalog import CATEGORIES
from .ui_primitives import info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# RENDERING (terminal)
# ═══════════════════════════════════════════════════════════════


_GRADE_COLOR = {"A": C.GREEN + C.BOLD, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "F": C.RED + C.BOLD}

def score_bar(score: float, width: int = 24) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 50 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def _loc(f: Dict[str, Any]) -> str:
    return f["file"] + (":" + str(f["line"]) if f["line"] else "")

def render_targets(rep: Dict[str, Any]) -> None:
    section("Targets audited")
    if not rep["targets"]:
        print("  │ " + color("no LDAP configuration artefacts found", C.DIM))
        return
    rows = []
    for t in rep["targets"]:
        rows.append([color(t["kind"], C.CYAN), t["label"], str(len(t["files"]))])
    table(["Kind", "Target", "Files"], rows, max_col=70)

def render_grade(rep: Dict[str, Any]) -> None:
    section("Directory Security Score")
    g = rep["grade"]
    if not rep["targets"]:
        print("  │ " + color("no grade: nothing was audited", C.ORANGE))
        return
    print("  │ Score : " + score_bar(rep["score"]) + " " + color(str(rep["score"]) + "/100", C.BOLD))
    print("  │ Grade : " + color(" " + g + " ", _GRADE_COLOR.get(g, C.WHITE)))
    print("  │ " + "  ".join(color(s.upper() + " " + str(rep["counts"].get(s, 0)), _SEV_COLOR[s])
                          for s in SEVERITIES))

def render_finding(f: Dict[str, Any], idx: int, verbose: bool = True) -> None:
    print("  │ " + color(str(idx).rjust(3) + ".", C.DIM) + " " + sev_label(f["severity"]) + " "
          + color(f["rule"], C.CYAN) + "  " + color(f["title"], C.WHITE + C.BOLD))
    print("  │        " + color("where   : ", C.DIM) + color(short(_loc(f), 90), C.BLUE)
          + (color("  [" + short(f["context"], 40) + "]", C.DIM) if f["context"] else ""))
    if f["evidence"] and CONFIG.get("show_evidence", True):
        print("  │        " + color("evidence: ", C.DIM) + color(short(f["evidence"], 100), C.YELLOW))
    print("  │        " + color("mapping : ", C.DIM) + color(f["cwe"] + "  ATT&CK " + f["mitre"], C.MAGENTA))
    if verbose:
        for i, ln in enumerate(textwrap.wrap(f["detail"], 88) or [""]):
            print("  │        " + color(("detail  : " if i == 0 else "          ") + ln, C.DIM))
        for i, ln in enumerate(textwrap.wrap(f["remediation"], 88) or [""]):
            print("  │        " + color(("fix     : " if i == 0 else "          ") + ln, C.GREEN))
    print("  │")

def render_findings(rep: Dict[str, Any], verbose: bool = True,
                    categories: Optional[List[str]] = None) -> None:
    ff = [f for f in rep["findings"] if not categories or f["category"] in categories]
    if not ff:
        section("Findings")
        ok("No findings at or above the selected severity.")
        return
    idx = 1
    for cat, cname in CATEGORIES.items():
        group = [f for f in ff if f["category"] == cat]
        if not group:
            continue
        section(cname + "  (" + str(len(group)) + ")")
        for f in group:
            render_finding(f, idx, verbose)
            idx += 1

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OLdapX Audit Report")
    info("Generated : " + rep["generated"] + "   elapsed " + str(rep["elapsed"]) + "s")
    if rep.get("source"):
        info("Source    : " + short(rep["source"], 100))
    render_targets(rep)
    if rep["errors"]:
        section("Parser notes")
        for e in rep["errors"][:30]:
            print("  │ " + color(e, C.ORANGE))
    render_findings(rep, verbose)
    if rep.get("accepted"):
        section("Accepted, not counted  (" + str(len(rep["accepted"])) + ")")
        for f in rep["accepted"]:
            print("  │ " + sev_label(f["severity"]) + " " + f["rule"] + "  " + short(_loc(f), 60) + " — "
                  + color(short(f["reason"], 60) + (" (until " + f["expires"] + ")" if f["expires"] else ""), C.DIM))
    for n in rep.get("notes") or []:
        info(n)
    render_grade(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print("  │ " + str(i) + ". " + sev_label(x["severity"]) + " " + x["title"])
            print("  │      " + color(short(x["remediation"], 100), C.DIM))

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: set = set()
    out: List[Dict[str, Any]] = []
    for f in sorted(rep["findings"], key=lambda x: -sev_rank(x["severity"])):
        if f["rule"] in seen or f["severity"] == "info":
            continue
        seen.add(f["rule"]); out.append(f)
        if len(out) >= n:
            break
    return out
