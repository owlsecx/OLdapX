from __future__ import annotations

from .colour_design_system import C, color
from .finding_model import sev_label
from .rule_catalog import CATEGORIES, RULES
from .ui_primitives import print_header, section, table

# ═══════════════════════════════════════════════════════════════
# RULE LISTING
# ═══════════════════════════════════════════════════════════════


def rules_text() -> str:
    L = []
    for rid, r in RULES.items():
        L.append(rid + "  " + r["severity"].upper().ljust(8) + " " + r["category"].ljust(11) + " "
                 + r["cwe"].ljust(8) + " " + r["mitre"].ljust(10) + " " + r["title"])
    return "\n".join(L)

def render_rules() -> None:
    print_header("OLdapX Rule Catalog (" + str(len(RULES)) + " rules)")
    for cat, cname in CATEGORIES.items():
        rows = [[color(rid, C.CYAN), sev_label(r["severity"]), r["cwe"], r["mitre"], r["title"]]
                for rid, r in RULES.items() if r["category"] == cat]
        if not rows:
            continue
        section(cname)
        table(["Rule", "Severity", "CWE", "ATT&CK", "Title"], rows, max_col=62)
