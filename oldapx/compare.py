from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .finding_model import SEVERITIES, sev_label
from .htmlkit import html_chip, html_page, html_table, html_tiles
from .ui_primitives import ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO REPORTS
# ═══════════════════════════════════════════════════════════════


def load_report(path: str) -> Dict[str, Any]:
    """Read a saved JSON report; raises ValueError / OSError."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    if (not isinstance(doc, dict) or doc.get("tool") != "OLdapX"
            or not isinstance(doc.get("findings"), list) or "grade" not in doc):
        raise ValueError(f"{path}: not an OLdapX JSON report")
    return doc


def _place(rep: Dict[str, Any], f: Dict[str, Any]) -> str:
    """File below the audited root, so that two extracted copies can be compared."""
    root = rep.get("root") or ""
    name = f["file"]
    if root and name.startswith(root.rstrip("/") + "/"):
        return name[len(root.rstrip("/")) + 1:]
    return Path(name).name


def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Findings that are new and findings that are gone; moved lines do not count."""
    def index(rep: Dict[str, Any], findings: List[Dict[str, Any]]) -> Dict[Tuple, Dict[str, Any]]:
        root = (rep.get("root") or "").rstrip("/")
        def cut(text: str) -> str:
            return text.replace(root + "/", "") if root else text
        return {(f["rule"], _place(rep, f), cut(f["context"]), cut(f["evidence"])): f for f in findings}

    a, b    = index(old, old["findings"]), index(new, new["findings"])
    excused = index(new, new.get("accepted") or [])
    head    = lambda rep: {"generated": rep.get("generated", ""), "grade": rep["grade"], "score": rep["score"],
                           "source": rep.get("source", "")}
    order   = lambda f: (SEVERITIES.index(f["severity"]), f["rule"], f["file"], f["line"])
    return {"tool": "OLdapX", "version": __version__, "type": "comparison", "old": head(old), "new": head(new),
            "added": sorted((f for k, f in b.items() if k not in a), key=order),
            "resolved": sorted((f for k, f in a.items() if k not in b and k not in excused), key=order)}


_DIFF_PARTS = (("added", "New since the old report"), ("resolved", "Resolved"))


def _diff_head(diff: Dict[str, Any]) -> List[str]:
    return [f"{t}: {diff[k]['generated']}  grade {diff[k]['grade']} ({diff[k]['score']})  {diff[k]['source']}"
            for t, k in (("Old", "old"), ("New", "new"))]


def _where(f: Dict[str, Any]) -> str:
    return f["file"] + (f":{f['line']}" if f["line"] else "")


def render_diff(diff: Dict[str, Any]) -> None:
    print_header("OLdapX Comparison")
    for line in _diff_head(diff):
        print("  " + line)
    if not diff["added"] and not diff["resolved"]:
        print(); ok("No differences.")
    for key, title in _DIFF_PARTS:
        if diff[key]:
            section(f"{title} ({len(diff[key])})")
        for f in diff[key]:
            print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {f['title']}")
            print(color(f"  │            {_where(f)}  {f['evidence']}", C.DIM))


def diff_to_txt(diff: Dict[str, Any]) -> str:
    lines = [f"OLdapX {__version__} — comparison"] + _diff_head(diff)
    for key, title in _DIFF_PARTS:
        lines += ["", f"{title.upper()} ({len(diff[key])})", "-" * 70]
        for f in diff[key]:
            lines += [f"[{f['severity'].upper()}] {f['rule']}  {f['title']}", f"    {_where(f)}  {f['evidence']}"]
    return "\n".join(lines) + "\n"


def diff_to_md(diff: Dict[str, Any]) -> str:
    lines = ["# OLdapX comparison", ""] + [f"- {x}" for x in _diff_head(diff)]
    for key, title in _DIFF_PARTS:
        lines += ["", f"## {title} ({len(diff[key])})", ""]
        lines += [f"- **[{f['severity'].upper()}] {f['rule']}** {f['title']} — `{_where(f)}`" for f in diff[key]]
    return "\n".join(lines) + "\n"


def diff_to_csv(diff: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["change", "rule", "severity", "title", "file", "line", "context", "evidence"])
    for key, _ in _DIFF_PARTS:
        for f in diff[key]:
            w.writerow([key] + [f[k] for k in ("rule", "severity", "title", "file", "line", "context", "evidence")])
    return buf.getvalue()


def diff_to_json(diff: Dict[str, Any]) -> str:
    return json.dumps(diff, indent=2)


def diff_to_html(diff: Dict[str, Any]) -> str:
    body = html_tiles([
        ("Old grade", diff["old"]["grade"], f"{diff['old']['score']}/100"),
        ("New grade", diff["new"]["grade"], f"{diff['new']['score']}/100"),
        ("New findings", len(diff["added"]), ""), ("Resolved", len(diff["resolved"]), "")])
    for key, title in _DIFF_PARTS:
        if diff[key]:
            body += f"<h2>{title}</h2>" + html_table(["Severity", "Rule", "Finding", "Where", "Evidence"], [
                [(html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"], _where(f), f["evidence"]]
                for f in diff[key]])
    if not diff["added"] and not diff["resolved"]:
        body += "<h2>No differences</h2>"
    return html_page("OLdapX", __version__, f"{__author__} · {__website__}", "audit comparison",
                     [("Old", diff["old"]["generated"]), ("New", diff["new"]["generated"])], body)


DIFF_FORMATS = {"txt": diff_to_txt, "md": diff_to_md, "json": diff_to_json, "csv": diff_to_csv,
                "html": diff_to_html}
