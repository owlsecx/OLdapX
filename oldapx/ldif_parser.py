from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# LDIF PARSER (tolerant)
# ═══════════════════════════════════════════════════════════════


def parse_ldif(text: str, source: str = "") -> List[Dict[str, Any]]:
    """Parse LDIF into entries: {'dn', 'line', 'attrs': [(name, value, line)], 'source'}.

    Handles folded lines, base64 ('::'), URL refs ('<'), comments, 'version:' lines,
    changetype records and garbage lines (skipped, never raising).
    """
    entries: List[Dict[str, Any]] = []
    logical: List[Tuple[str, int]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if line.startswith(" ") and logical and logical[-1][0] != "":
            logical[-1] = (logical[-1][0] + line[1:], logical[-1][1])
            continue
        if line.startswith("#"):
            continue
        logical.append((line, n))
    cur: Optional[Dict[str, Any]] = None
    for line, n in logical:
        if not line.strip():
            if cur is not None:
                entries.append(cur); cur = None
            continue
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        name = name.strip()
        if not name or " " in name:
            continue
        if rest.startswith(":"):
            enc = rest[1:].strip()
            try:
                val = base64.b64decode(enc + "=" * (-len(enc) % 4), validate=False).decode(
                    "utf-8", errors="replace")
            except (ValueError, TypeError):
                val = enc
        elif rest.startswith("<"):
            val = rest[1:].strip()
        else:
            val = rest.strip()
        lname = name.lower()
        if lname == "version" and cur is None:
            continue
        if lname == "dn":
            if cur is not None:
                entries.append(cur)
            cur = {"dn": val, "line": n, "attrs": [], "source": source}
            continue
        if cur is None:
            cur = {"dn": "", "line": n, "attrs": [], "source": source}
        if lname in ("changetype", "-"):
            continue
        cur["attrs"].append((name, val, n))
    if cur is not None:
        entries.append(cur)
    return entries

def attr_values(entry: Dict[str, Any], name: str) -> List[Tuple[str, int]]:
    ln = name.lower()
    return [(v, n) for (a, v, n) in entry["attrs"] if a.lower() == ln]

def attr_first(entry: Dict[str, Any], name: str, default: str = "") -> str:
    vals = attr_values(entry, name)
    return vals[0][0] if vals else default

def object_classes(entry: Dict[str, Any]) -> List[str]:
    return [v.lower() for v, _ in attr_values(entry, "objectClass")]

def classify_ldif(entries: List[Dict[str, Any]]) -> str:
    """Return 'cnconfig', '389ds', 'apacheds' or 'data'."""
    olc = nss = ads = 0
    for e in entries:
        for a, _, _ in e["attrs"]:
            al = a.lower()
            if al.startswith("olc"):
                olc += 1
            elif al.startswith("nsslapd-") or al.startswith("nsds5"):
                nss += 1
            elif al.startswith("ads-"):
                ads += 1
    best = max(olc, nss, ads)
    if best == 0:
        return "data"
    if best == olc:
        return "cnconfig"
    if best == nss:
        return "389ds"
    return "apacheds"
