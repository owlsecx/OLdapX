from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .file_helpers import read_text
from .ldif_parser import attr_first, attr_values, parse_ldif
from .tokenizer import strip_index, tokenize

# ═══════════════════════════════════════════════════════════════
# UNIFIED OPENLDAP SERVER MODEL
# ═══════════════════════════════════════════════════════════════


_OLC_MAP: Dict[str, str] = {
    "disallows": "disallow", "allows": "allow", "requires": "require",
    "passwordhash": "password-hash", "saslsecprops": "sasl-secprops",
    "authzregexp": "authz-regexp", "authzpolicy": "authz-policy",
    "ppolicyhashcleartext": "ppolicy_hash_cleartext",
    "ppolicydefault": "ppolicy_default", "moduleload": "moduleload",
    "rootpw": "rootpw", "rootdn": "rootdn", "access": "access",
    "dbdirectory": "directory", "overlay": "overlay",
}

def olc_key(attr: str) -> str:
    a = attr.strip()
    k = a[3:] if a.lower().startswith("olc") else a
    k = k.lower()
    return _OLC_MAP.get(k, k)

def new_server(kind: str, label: str) -> Dict[str, Any]:
    return {"kind": kind, "label": label, "files": [], "global": [],
            "databases": [], "entries": [], "secret_files": [], "notes": []}

def directive(key: str, value: str, file: str, line: int) -> Dict[str, Any]:
    return {"key": key.lower(), "value": value, "file": file, "line": line}

def new_db(dtype: str, file: str, line: int, dn: str = "") -> Dict[str, Any]:
    return {"type": dtype.lower(), "file": file, "line": line, "dn": dn,
            "directives": [], "overlays": []}

def dget(dirs: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    k = key.lower()
    return [d for d in dirs if d["key"] == k]

def dfirst(dirs: List[Dict[str, Any]], key: str) -> Optional[Dict[str, Any]]:
    r = dget(dirs, key)
    return r[0] if r else None

def db_suffix(db: Dict[str, Any]) -> str:
    d = dfirst(db["directives"], "suffix")
    return d["value"] if d else ""

def db_label(db: Dict[str, Any]) -> str:
    s = db_suffix(db)
    return db["type"] + (" (" + s + ")" if s else "")

def frontend_dirs(srv: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Global directives plus those of an explicit 'frontend' database."""
    out = list(srv["global"])
    for db in srv["databases"]:
        if db["type"] == "frontend":
            out.extend(db["directives"])
    return out

def data_databases(srv: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [db for db in srv["databases"] if db["type"] not in ("frontend", "config", "monitor")]

def parse_slapd_conf(text: str, file: str, srv: Optional[Dict[str, Any]] = None,
                     root: Optional[Path] = None, seen: Optional[set] = None,
                     depth: int = 0) -> Dict[str, Any]:
    """Parse an OpenLDAP slapd.conf (with include support) into the server model."""
    if srv is None:
        srv = new_server("openldap", "OpenLDAP slapd.conf")
    if seen is None:
        seen = set()
    srv["files"].append(file)
    logical: List[Tuple[str, int]] = []
    comment = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        if line.startswith("#"):
            comment = True
            continue
        if line[:1] in (" ", "\t") and comment or line.lstrip().startswith("#"):
            continue            # a comment may be continued on indented lines, too
        comment = False
        if line[:1] in (" ", "\t") and logical:
            logical[-1] = (logical[-1][0] + " " + line.strip(), logical[-1][1])
        else:
            logical.append((line.strip(), n))
    cur_db: Optional[Dict[str, Any]] = srv["databases"][-1] if srv["databases"] else None
    for line, n in logical:
        toks = tokenize(line)
        if not toks:
            continue
        key = toks[0].lower()
        value = line[len(toks[0]):].strip() if line.startswith(toks[0]) else " ".join(toks[1:])
        if key == "database":
            dtype = toks[1] if len(toks) > 1 else "unknown"
            cur_db = new_db(dtype, file, n)
            srv["databases"].append(cur_db)
            continue
        if key == "backend":
            continue
        if key == "include" and len(toks) > 1:
            inc = toks[1]
            if inc.endswith(".schema"):
                continue
            p = Path(inc)
            if root is not None and p.is_absolute():
                p = root / str(p).lstrip("/")
            elif not p.is_absolute():
                p = Path(file).parent / p
            key_s = str(p)
            if key_s in seen or depth > 8:
                continue
            seen.add(key_s)
            t = read_text(p)
            if t is None:
                srv["notes"].append(f"include not read, its rules are missing here: {p} (from {file}:{n})")
            else:
                before = len(srv["databases"])
                parse_slapd_conf(t, str(p), srv, root, seen, depth + 1)
                if len(srv["databases"]) > before:
                    cur_db = srv["databases"][-1]
            continue
        d = directive(key, value, file, n)
        if key == "overlay" and cur_db is not None:
            cur_db["overlays"].append(toks[1].lower() if len(toks) > 1 else "")
        if cur_db is None:
            srv["global"].append(d)
        else:
            cur_db["directives"].append(d)
    return srv

def _db_type_from_dn(dn: str) -> Tuple[str, str]:
    """Return (db rdn key, type) for 'olcDatabase={1}mdb,cn=config'."""
    first = dn.split(",", 1)[0]
    if "=" not in first:
        return "", ""
    v = first.split("=", 1)[1]
    return first.lower(), strip_index(v).lower()

def cnconfig_from_entries(entries: List[Dict[str, Any]], label: str,
                          srv: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convert cn=config LDIF entries into the unified server model."""
    if srv is None:
        srv = new_server("openldap", label)
    dbs: Dict[str, Dict[str, Any]] = {}
    pending_overlays: List[Tuple[str, Dict[str, Any]]] = []
    for e in entries:
        dn = re.sub(r"\s*,\s*", ",", e["dn"].strip())
        dnl = dn.lower()
        src = e.get("source", "")
        if src and src not in srv["files"]:
            srv["files"].append(src)
        if "cn=schema" in dnl:
            continue
        if dnl.startswith("olcoverlay="):
            pending_overlays.append((dnl, e)); continue
        if dnl.startswith("olcdatabase="):
            rkey, dtype = _db_type_from_dn(dn)
            vals = attr_values(e, "olcDatabase")
            if vals:
                dtype = strip_index(vals[0][0]).lower() or dtype
            db = new_db(dtype or "unknown", src, e["line"], dn)
            for a, v, n in e["attrs"]:
                if a.lower().startswith("olc") and a.lower() != "olcdatabase":
                    db["directives"].append(directive(olc_key(a), v, src, n))
            dbs[rkey] = db
            srv["databases"].append(db)
            continue
        if dnl == "cn=config" or dnl.startswith("cn=module") or dnl.endswith(",cn=config") \
                or dnl == "":
            for a, v, n in e["attrs"]:
                if a.lower().startswith("olc"):
                    srv["global"].append(directive(olc_key(a), v, src, n))
    for dnl, e in pending_overlays:
        parts = dnl.split(",", 1)
        parent = parts[1].split(",", 1)[0] if len(parts) > 1 else ""
        ov = strip_index(attr_first(e, "olcOverlay") or parts[0].split("=", 1)[-1]).lower()
        db = dbs.get(parent)
        if db is None:
            db = new_db("unknown", e.get("source", ""), e["line"], parent)
            dbs[parent] = db; srv["databases"].append(db)
        db["overlays"].append(ov)
        for a, v, n in e["attrs"]:
            if a.lower().startswith("olc") and a.lower() != "olcoverlay":
                db["directives"].append(directive(olc_key(a), v, e.get("source", ""), n))
    return srv

def parse_slapd_d(dirpath: Path) -> Optional[Dict[str, Any]]:
    """Parse an OpenLDAP slapd.d directory tree (cn=config.ldif + cn=config/*)."""
    files: List[Path] = []
    try:
        for p in sorted(dirpath.rglob("*.ldif")):
            if "cn=schema" in str(p).lower():
                continue
            files.append(p)
    except OSError:
        return None
    if not files:
        return None
    entries: List[Dict[str, Any]] = []
    unread: List[str] = []
    for p in files[:2000]:
        t = read_text(p)
        if t is None:
            unread.append(f"not read, its rules are missing here: {p}")
            continue
        entries.extend(parse_ldif(t, str(p)))
    if not entries:
        return None
    srv = cnconfig_from_entries(entries, "OpenLDAP slapd.d (" + str(dirpath) + ")")
    srv["secret_files"] = [str(p) for p in files]
    srv["notes"] = unread
    return srv
