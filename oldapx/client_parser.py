from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

# ═══════════════════════════════════════════════════════════════
# CLIENT CONFIG PARSER (ldap.conf / nslcd / pam_ldap / sssd)
# ═══════════════════════════════════════════════════════════════


def client_flavor(path: str, text: str) -> str:
    name = Path(path).name.lower()
    if "sssd" in name or re.search(r"^\s*\[domain/", text, re.M):
        return "sssd"
    if "nslcd" in name:
        return "nslcd"
    if "pam_ldap" in name or "libnss" in name or name == "ldap.conf" and \
            re.search(r"^\s*(host|rootbinddn|pam_\w+|nss_\w+|tls_checkpeer)\b", text, re.M | re.I):
        return "pamldap"
    return "openldap"

def parse_client_conf(text: str, file: str) -> Dict[str, Any]:
    """Parse a client config into {'flavor','file','items':[{key,value,line,section}]}."""
    flavor = client_flavor(file, text)
    items: List[Dict[str, Any]] = []
    section_name = ""
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section_name = line[1:-1].strip().lower(); continue
        if flavor == "sssd":
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        items.append({"key": k.strip().lower(), "value": v.strip(), "line": n,
                      "section": section_name})
    return {"flavor": flavor, "file": file, "items": items}

def cget(conf: Dict[str, Any], *keys: str) -> List[Dict[str, Any]]:
    ks = {k.lower() for k in keys}
    return [i for i in conf["items"] if i["key"] in ks]
