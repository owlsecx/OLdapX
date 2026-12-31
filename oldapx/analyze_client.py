from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .client_parser import cget
from .file_helpers import file_mode, group_or_world_readable, mask, read_text, world_readable
from .rule_catalog import RULES, finding
from .tls_helpers import is_cleartext_uri, is_loopback_uri, split_uris

# ═══════════════════════════════════════════════════════════════
# ANALYZER — CLIENT CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_CLIENT_KEYS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "openldap": {"uri": ("uri", "host"), "reqcert": ("tls_reqcert",), "ca": ("tls_cacert", "tls_cacertdir"),
                 "pw": ("bindpw",), "dn": ("binddn",), "starttls": (), "sasl": ("sasl_secprops",)},
    "nslcd":    {"uri": ("uri",), "reqcert": ("tls_reqcert",), "ca": ("tls_cacertfile", "tls_cacertdir"),
                 "pw": ("bindpw", "rootpwmodpw"), "dn": ("binddn", "rootpwmoddn"), "starttls": ("ssl",),
                 "sasl": ("sasl_secprops",)},
    "pamldap":  {"uri": ("uri", "host"), "reqcert": ("tls_reqcert", "tls_checkpeer"),
                 "ca": ("tls_cacertfile", "tls_cacertdir"), "pw": ("bindpw", "rootbindpw"),
                 "dn": ("binddn", "rootbinddn"), "starttls": ("ssl",), "sasl": ("sasl_secprops",)},
    "sssd":     {"uri": ("ldap_uri", "ldap_backup_uri", "ldap_chpass_uri"),
                 "reqcert": ("ldap_tls_reqcert",), "ca": ("ldap_tls_cacert", "ldap_tls_cacertdir"),
                 "pw": ("ldap_default_authtok",), "dn": ("ldap_default_bind_dn",),
                 "starttls": ("ldap_id_use_start_tls",), "sasl": ("ldap_sasl_minssf",)},
}

_ADMIN_DN_RE = re.compile(r"^\s*(cn|uid)\s*=\s*(admin|administrator|manager|root|directory manager|"
                          r"ldapadmin|admin\w*)\s*(,|$)", re.I)

def analyze_client(conf: Dict[str, Any], root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fl = conf["flavor"]
    sections = list(dict.fromkeys(i["section"] for i in conf["items"]))
    if fl == "sssd" and len(sections) > 1:      # each [domain/…] stands on its own
        for name in sections:
            out.extend(analyze_client(dict(conf, items=[i for i in conf["items"] if i["section"] == name]), root))
        return out
    keys = _CLIENT_KEYS.get(fl, _CLIENT_KEYS["openldap"])
    f = conf["file"]
    ctx = "client " + fl + " (" + Path(f).name + ")"
    if fl == "sssd" and sections and sections[0]:
        ctx += " [" + sections[0] + "]"
    starttls = False
    for it in cget(conf, *keys["starttls"]):
        v = it["value"].strip().lower()
        if v in ("start_tls", "starttls", "true", "yes", "on") and fl != "nslcd":
            starttls = True
        if fl == "nslcd" and v in ("start_tls", "starttls", "on", "yes"):
            starttls = True
    never_tls = [i for i in conf["items"] if i["key"] == "ldap_auth_disable_tls_never_use_in_production"
                 and i["value"].strip().lower() in ("true", "yes", "1")]
    for i in never_tls:
        out.append(finding("LDX-070", f, i["line"], i["key"] + " = " + i["value"], context=ctx,
                           severity="critical", detail="SSSD explicitly allows authentication over cleartext."))
    uses_tls = starttls
    for it in cget(conf, *keys["uri"]):
        uris = split_uris(it["value"])
        if it["key"] == "host":
            uris = ["ldap://" + h for h in uris]
        for u in uris:
            if u.lower().startswith("ldaps://"):
                uses_tls = True
            if is_cleartext_uri(u) and not starttls and not is_loopback_uri(u):
                out.append(finding("LDX-070", f, it["line"], it["key"] + " " + u, context=ctx,
                                   detail=("OpenLDAP client libraries only encrypt ldaps:// URIs or "
                                           "explicit StartTLS (-ZZ); " if fl == "openldap" else "")
                                   + "binds to " + u + " are sent in cleartext."))
    for it in cget(conf, *keys["reqcert"]):
        v = it["value"].strip().lower()
        if (it["key"] == "tls_checkpeer" and v in ("no", "false", "off")) or v in ("never", "allow"):
            out.append(finding("LDX-071", f, it["line"], it["key"] + " " + it["value"], context=ctx))
        elif v == "try":
            out.append(finding("LDX-071", f, it["line"], it["key"] + " " + it["value"], context=ctx,
                               severity="medium",
                               detail="'try' continues when the certificate is missing (not when invalid)."))
    wr = root is not None and Path(f).exists() and world_readable(Path(f))
    for it in cget(conf, *keys["pw"]):
        if not it["value"].strip():
            continue
        typ = [i for i in conf["items"] if i["key"] == "ldap_default_authtok_type"
               and i["section"] == it["section"]]
        obf = bool(typ and "obfuscated" in typ[0]["value"].lower())
        out.append(finding("LDX-072", f, it["line"], it["key"] + " " + mask(it["value"]), context=ctx,
                           severity="critical" if wr else ("medium" if obf else None),
                           detail=("File is world-readable — any local user can read the bind password. "
                                   if wr else "") + ("Value is only obfuscated (reversible). " if obf else "")
                           + RULES["LDX-072"]["description"]))
    for it in cget(conf, *keys["dn"]):
        if _ADMIN_DN_RE.match(it["value"].strip().strip("\"'")):
            out.append(finding("LDX-075", f, it["line"], it["key"] + " " + it["value"], context=ctx))
    if uses_tls and not cget(conf, *keys["ca"]):
        out.append(finding("LDX-073", f, 0, "no " + "/".join(keys["ca"]) + " configured", context=ctx))
    for it in cget(conf, *keys["sasl"]):
        v = it["value"].strip().lower()
        if v == "none" or re.search(r"minssf=0\b", v) or v == "0":
            out.append(finding("LDX-074", f, it["line"], it["key"] + " " + it["value"], context=ctx))
    return out

def analyze_secret_file(path: Path) -> List[Dict[str, Any]]:
    """/etc/ldap.secret, /etc/pam_ldap.secret, nslcd bindpw files."""
    out: List[Dict[str, Any]] = []
    t = read_text(path)
    if t is None or not t.strip():
        return out
    sev = "critical" if world_readable(path) else ("medium" if group_or_world_readable(path) else "low")
    out.append(finding("LDX-072", str(path), 1, path.name + " contains " + mask(t.strip()),
                       context="client secret file", severity=sev,
                       detail="Root bind password file (mode " + oct(file_mode(path) or 0) + ")."))
    return out

def analyze_default_slapd(text: str, file: str) -> List[Dict[str, Any]]:
    """/etc/default/slapd or /etc/sysconfig/slapd — listener URLs."""
    out: List[Dict[str, Any]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*(SLAPD_SERVICES|SLAPD_URLS|SLAPD_OPTIONS)\s*=\s*(.*)$", raw)
        if not m:
            continue
        val = m.group(2).strip().strip("\"'")
        urls = re.findall(r"ldaps?i?://[^\s\"']*", val)
        if m.group(1) == "SLAPD_OPTIONS":
            hm = re.search(r"-h\s+[\"']?([^\"']+)", val)
            urls = re.findall(r"ldaps?i?://[^\s\"']*", hm.group(1)) if hm else []
        for u in urls:
            if is_cleartext_uri(u) and not is_loopback_uri(u):
                out.append(finding("LDX-012", file, n, m.group(1) + "=" + val, context="slapd listener",
                                   detail="Listener " + u + " accepts cleartext LDAP on "
                                   + ("all interfaces" if u.lower() in ("ldap:///", "ldap://") else "a network interface")
                                   + "."))
                break
    return out
