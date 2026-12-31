from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, Iterable, List

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY (offline tree / single files)
# ═══════════════════════════════════════════════════════════════


_CLIENT_NAMES = {"ldap.conf", "nslcd.conf", "pam_ldap.conf", "libnss-ldap.conf", "sssd.conf",
                 ".ldaprc", "ldaprc", "nss_ldap.conf", "pam-ldap.conf"}
_SECRET_NAMES = {"ldap.secret", "pam_ldap.secret", "libnss-ldap.secret", "nslcd.secret"}
_SKIP_DIRS = {"proc", "sys", "dev", "run", ".git", "node_modules", "__pycache__", "snap",
              "lost+found", "tmp", ".cache"}
_SYSTEM_SUBTREES = ["etc", "usr/local/etc", "opt", "var/lib/dirsrv", "var/lib/ldap",
                    "var/lib/apacheds", "var/lib/apacheds-2.0.0-M24", "srv", "root", "home"]

def _is_slapd_conf_name(name: str) -> bool:
    n = name.lower()
    return bool(re.fullmatch(r"slapd([._-][\w.-]*)?\.conf", n)) or n == "slapd.conf"

def _walk(base: Path, max_depth: int, limit: int = 60000) -> Iterable[Path]:
    base_depth = len(base.parts)
    count = 0
    for dirpath, dirnames, filenames in os.walk(str(base), followlinks=False):
        dp = Path(dirpath)
        depth = len(dp.parts) - base_depth
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and d != "cn=schema" and depth < max_depth]
        for fn in filenames:
            count += 1
            if count > limit:
                return
            yield dp / fn

def discover(root: Path) -> Dict[str, List[Path]]:
    """Locate LDAP configuration artefacts beneath root (read-only)."""
    found: Dict[str, List[Path]] = {"slapd_conf": [], "slapd_d": [], "ldif": [], "client": [],
                                    "secret": [], "default": []}
    max_depth = int(CONFIG.get("max_depth", 12))
    bases: List[Path]
    if str(root.resolve()) == "/":
        bases = [root / s for s in _SYSTEM_SUBTREES if (root / s).is_dir()]
        max_depth = min(max_depth, 6)
    else:
        bases = [root]
    slapd_d_roots: set = set()
    for base in bases:
        for p in _walk(base, max_depth):
            sp = str(p)
            name = p.name.lower()
            if "/slapd.d/" in sp.replace(os.sep, "/") + "/" and name.endswith(".ldif"):
                idx = sp.replace(os.sep, "/").find("/slapd.d/")
                slapd_d_roots.add(sp[:idx + len("/slapd.d")])
                continue
            try:
                if p.is_symlink() or not p.is_file():
                    continue
            except OSError:
                continue
            if _is_slapd_conf_name(name):
                found["slapd_conf"].append(p)
            elif name.endswith(".ldif"):
                found["ldif"].append(p)
            elif name in _CLIENT_NAMES or (p.parent.name == "conf.d" and p.parent.parent.name == "sssd"
                                           and name.endswith(".conf")):
                found["client"].append(p)
            elif name in _SECRET_NAMES:
                found["secret"].append(p)
            elif name == "slapd" and p.parent.name in ("default", "sysconfig"):
                found["default"].append(p)
    found["slapd_d"] = [Path(x) for x in sorted(slapd_d_roots)]
    for k in found:
        found[k] = sorted(set(found[k]))
    return found
