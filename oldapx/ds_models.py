from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .ldif_parser import attr_values
from .server_model import new_server

# ═══════════════════════════════════════════════════════════════
# 389-DS / FREEIPA / APACHEDS MODELS
# ═══════════════════════════════════════════════════════════════


def entries_server(kind: str, entries: List[Dict[str, Any]], label: str) -> Dict[str, Any]:
    """Server model for entry-oriented configs (389-ds / FreeIPA dse.ldif, ApacheDS config.ldif)."""
    srv = new_server(kind, label)
    srv["entries"] = entries
    for e in entries:
        s = e.get("source", "")
        if s and s not in srv["files"]:
            srv["files"].append(s)
    return srv

def ds389_attr(srv: Dict[str, Any], dn_pred: str, attr: str) -> Optional[Tuple[str, int, str]]:
    """First value of attr in entries whose DN matches dn_pred (lowercase exact)."""
    for e in srv["entries"]:
        if re.sub(r"\s*,\s*", ",", e["dn"].strip().lower()) == dn_pred:
            vals = attr_values(e, attr)
            if vals:
                return vals[0][0], vals[0][1], e.get("source", "")
    return None
