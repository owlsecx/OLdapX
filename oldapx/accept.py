from __future__ import annotations

import json
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List

from .audit_engine import count_findings, compute_score
from .rule_catalog import RULES

# ═══════════════════════════════════════════════════════════════
# ACCEPTED FINDINGS
# ═══════════════════════════════════════════════════════════════


# One JSON list; each entry accepts one rule in some places:
#   {"rule": "LDX-043", "where": "*/slapd.conf", "reason": "...", "expires": "2027-06-30"}
# "where" is compared with the file, "file:line" and the context of a finding
# and may use * and ?; "expires" is optional. Accepted findings leave the
# score but stay listed in every report.

def load_accepted(path: str) -> List[Dict[str, str]]:
    """Read and check an accepted-findings file; raises ValueError / OSError."""
    text = Path(path).expanduser().read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of entries")
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k].strip()
                                              for k in ("rule", "where", "reason")):
            raise ValueError(f"{path}: entry {i} needs rule, where and reason")
        e["rule"] = e["rule"].strip().upper()
        if e["rule"] not in RULES:
            raise ValueError(f"{path}: entry {i}: unknown rule {e['rule']}")
        if e.get("expires"):
            try:
                date.fromisoformat(str(e["expires"]))
            except ValueError:
                raise ValueError(f"{path}: entry {i}: expires must be YYYY-MM-DD") from None
    return data


def _matches(entry: Dict[str, str], f: Dict[str, Any]) -> bool:
    where = entry["where"].strip()
    return entry["rule"] == f["rule"] and any(
        fnmatchcase(text, where) for text in (f["file"], f"{f['file']}:{f['line']}", f["context"]) if text)


def apply_accepted(rep: Dict[str, Any], entries: List[Dict[str, str]]) -> Dict[str, Any]:
    """The report without the accepted findings, which move to rep["accepted"]."""
    today  = date.today().isoformat()
    active = [e for e in entries if not e.get("expires") or str(e["expires"]) >= today]
    notes  = [f"acceptance expired on {e['expires']}: {e['rule']} {e['where']}"
              for e in entries if e not in active]
    still, accepted, used = [], [], []
    for f in rep["findings"]:
        hit = next((e for e in active if _matches(e, f)), None)
        if hit is None:
            still.append(f)
        else:
            used.append(hit)
            accepted.append(dict(f, reason=hit["reason"], expires=hit.get("expires", "")))
    notes += [f"acceptance matched nothing: {e['rule']} {e['where']}" for e in active if e not in used]
    score, grade = compute_score(still)
    return dict(rep, findings=still, accepted=accepted, notes=notes, counts=count_findings(still),
                score=score, grade=grade)
