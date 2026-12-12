from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .acl_engine import SENSITIVE_ATTRS
from .analyze_openldap import _first_file
from .ds_models import ds389_attr
from .file_helpers import file_mode, mask, short, world_readable
from .ldif_parser import attr_first, attr_values, object_classes
from .password_schemes import classify_389_scheme, classify_password
from .rule_catalog import finding
from .tls_helpers import is_cleartext_uri, weak_cipher_tokens, weak_tls_proto

# ═══════════════════════════════════════════════════════════════
# ANALYZER — 389-DS / FREEIPA
# ═══════════════════════════════════════════════════════════════


def _onoff(v: Optional[str], default: bool) -> bool:
    if v is None:
        return default
    return v.strip().lower() in ("on", "true", "yes", "1")

def parse_aci(aci: str) -> Dict[str, Any]:
    """Very tolerant 389-ds ACI parser."""
    a = aci.strip()
    res: Dict[str, Any] = {"targetattr": None, "negated": False, "rights": [], "userdn": [],
                           "groupdn": [], "deny": False, "raw": a}
    m = re.search(r'\(\s*targetattr\s*(!?=)\s*"([^"]*)"\s*\)', a, re.I)
    if m:
        res["negated"] = m.group(1) == "!="
        res["targetattr"] = [x.strip().lower() for x in re.split(r"\|\||,", m.group(2)) if x.strip()]
    for pm in re.finditer(r"\b(allow|deny)\s*\(([^)]*)\)", a, re.I):
        if pm.group(1).lower() == "deny":
            res["deny"] = True
            continue
        res["rights"].extend(x.strip().lower() for x in pm.group(2).split(",") if x.strip())
    res["userdn"] = [x.lower() for x in re.findall(r'userdn\s*!?=\s*"([^"]*)"', a, re.I)]
    res["groupdn"] = [x.lower() for x in re.findall(r'groupdn\s*!?=\s*"([^"]*)"', a, re.I)]
    return res

def aci_covers_password(p: Dict[str, Any]) -> bool:
    ta = p["targetattr"]
    if ta is None:
        return True
    if p["negated"]:
        return "userpassword" not in ta
    return "*" in ta or bool(set(ta) & SENSITIVE_ATTRS)

def analyze_389(srv: Dict[str, Any], root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    f0 = _first_file(srv)
    ctx = srv["label"]

    def cfg(attr: str, dn: str = "cn=config") -> Optional[Tuple[str, int, str]]:
        return ds389_attr(srv, dn, attr)

    v = cfg("nsslapd-allow-anonymous-access")
    if v is None or v[0].strip().lower() == "on":
        out.append(finding("LDX-001", v[2] if v else f0, v[1] if v else 0,
                           "nsslapd-allow-anonymous-access: " + (v[0] if v else "unset (default on)"),
                           context=ctx))
    v = cfg("nsslapd-allow-unauthenticated-binds")
    if v is not None and _onoff(v[0], False):
        out.append(finding("LDX-002", v[2], v[1], "nsslapd-allow-unauthenticated-binds: " + v[0], context=ctx))
    v = cfg("nsslapd-security")
    if v is None or not _onoff(v[0], False):
        out.append(finding("LDX-010", v[2] if v else f0, v[1] if v else 0,
                           "nsslapd-security: " + (v[0] if v else "unset (default off)"), context=ctx))
    rsb = cfg("nsslapd-require-secure-binds")
    mssf = cfg("nsslapd-minssf")
    ssf_ok = False
    if mssf is not None:
        try:
            ssf_ok = int(mssf[0]) >= 128
        except ValueError:
            ssf_ok = False
    if not ssf_ok and (rsb is None or not _onoff(rsb[0], False)):
        out.append(finding("LDX-011", rsb[2] if rsb else f0, rsb[1] if rsb else 0,
                           "nsslapd-require-secure-binds: " + (rsb[0] if rsb else "unset")
                           + "; nsslapd-minssf: " + (mssf[0] if mssf else "0"), context=ctx))
    enc = "cn=encryption,cn=config"
    svm = cfg("sslVersionMin", enc)
    if svm is not None and weak_tls_proto(svm[0]):
        out.append(finding("LDX-014", svm[2], svm[1], "sslVersionMin: " + svm[0], context=ctx))
    s3 = cfg("nsSSL3", enc)
    if s3 is not None and _onoff(s3[0], False):
        out.append(finding("LDX-014", s3[2], s3[1], "nsSSL3: " + s3[0], context=ctx, severity="high"))
    ciph = cfg("nsSSL3Ciphers", enc)
    if ciph is not None:
        enabled = [c.strip() for c in ciph[0].split(",") if c.strip().startswith("+")]
        bad = [c for c in enabled if c.lower() == "+all" or weak_cipher_tokens(c.lstrip("+").replace("_", "-"))
               or re.search(r"rc4|des|null|export|md5", c, re.I)]
        if bad:
            out.append(finding("LDX-013", ciph[2], ciph[1], "nsSSL3Ciphers: " + short(ciph[0], 100),
                               context=ctx, detail="Weak ciphers enabled: " + ", ".join(bad[:8])))
    rp = cfg("nsslapd-rootpw")
    if rp is not None:
        st, sch = classify_password(rp[0])
        if st == "cleartext":
            out.append(finding("LDX-020", rp[2], rp[1], "nsslapd-rootpw: " + mask(rp[0]), context=ctx))
        elif st == "weak":
            out.append(finding("LDX-021", rp[2], rp[1], "nsslapd-rootpw: {" + sch + "}…", context=ctx))
    for attr in ("nsslapd-rootpwstoragescheme", "passwordStorageScheme"):
        s = cfg(attr)
        if s is not None and classify_389_scheme(s[0]) in ("weak", "cleartext"):
            out.append(finding("LDX-022", s[2], s[1], attr + ": " + s[0], context=ctx))
    lk = cfg("passwordLockout")
    if lk is None or not _onoff(lk[0], False):
        out.append(finding("LDX-025", lk[2] if lk else f0, lk[1] if lk else 0,
                           "passwordLockout: " + (lk[0] if lk else "unset (off)"), context=ctx))
    for attr, rule in (("nsslapd-sizelimit", "LDX-040"), ("nsslapd-timelimit", "LDX-041")):
        s = cfg(attr)
        if s is not None and s[0].strip() == "-1":
            out.append(finding(rule, s[2], s[1], attr + ": -1", context=ctx))
    it = cfg("nsslapd-idletimeout")
    if it is None or it[0].strip() in ("0", "-1"):
        out.append(finding("LDX-043", it[2] if it else f0, it[1] if it else 0,
                           "nsslapd-idletimeout: " + (it[0] if it else "unset (0)"), context=ctx))
    for e in srv["entries"]:
        for attr in ("nsslapd-lookthroughlimit", "nsslapd-idlistscanlimit", "nsslapd-pagedsizelimit"):
            for val, n in attr_values(e, attr):
                if val.strip() == "-1":
                    out.append(finding("LDX-044", e.get("source", f0), n, attr + ": -1", context=e["dn"]))
    al = cfg("nsslapd-accesslog-logging-enabled")
    if al is not None and not _onoff(al[0], True):
        out.append(finding("LDX-060", al[2], al[1], "nsslapd-accesslog-logging-enabled: " + al[0], context=ctx))
    # ACIs
    for e in srv["entries"]:
        for val, n in attr_values(e, "aci"):
            p = parse_aci(val)
            if p["deny"] and not p["rights"]:
                continue
            anyone = any(u.startswith("ldap:///anyone") for u in p["userdn"])
            alluser = any(u.startswith("ldap:///all") for u in p["userdn"])
            rights = set(p["rights"])
            writeish = rights & {"write", "add", "delete", "all", "selfwrite", "proxy"}
            ev = "aci on " + (e["dn"] or "?") + ": " + short(val, 120)
            if anyone and (writeish - {"selfwrite"}):
                out.append(finding("LDX-036", e.get("source", f0), n, ev, context=e["dn"],
                                   detail="ldap:///anyone granted " + ", ".join(sorted(writeish))))
            elif anyone and rights & {"read", "search", "compare"} and aci_covers_password(p):
                out.append(finding("LDX-036", e.get("source", f0), n, ev, context=e["dn"], severity="high",
                                   detail="Anonymous read/search/compare covers userPassword/secret attributes."))
            elif alluser and (writeish - {"selfwrite"}) and aci_covers_password(p):
                out.append(finding("LDX-032", e.get("source", f0), n, ev, context=e["dn"]))
            elif anyone and rights & {"read", "search"} and p["targetattr"] and "*" in p["targetattr"] \
                    and not p["negated"]:
                out.append(finding("LDX-034", e.get("source", f0), n, ev, context=e["dn"]))
    # Replication agreements
    for e in srv["entries"]:
        oc = object_classes(e)
        if "nsds5replicationagreement" not in oc and "nsdswindowsreplicationagreement" not in oc:
            continue
        host = attr_first(e, "nsDS5ReplicaHost", "?")
        tr = attr_first(e, "nsDS5ReplicaTransportInfo", "LDAP")
        ev = "agreement " + (e["dn"].split(",", 1)[0]) + " -> " + host
        src = e.get("source", f0)
        if tr.strip().upper() == "LDAP":
            out.append(finding("LDX-050", src, e["line"], ev + " transport=" + tr, context=e["dn"]))
        cr = attr_values(e, "nsDS5ReplicaCredentials")
        if cr and not cr[0][0].startswith("{"):
            out.append(finding("LDX-051", src, cr[0][1], ev + " credentials=" + mask(cr[0][0]),
                               context=e["dn"]))
        bm = attr_first(e, "nsDS5ReplicaBindMethod", "SIMPLE").upper()
        if bm == "SIMPLE" and tr.strip().upper() == "LDAP":
            out.append(finding("LDX-053", src, e["line"], ev + " bindmethod=SIMPLE", context=e["dn"],
                               severity="medium"))
    # Referrals
    for e in srv["entries"]:
        for val, n in attr_values(e, "nsslapd-referral") + attr_values(e, "ref"):
            if is_cleartext_uri(val):
                out.append(finding("LDX-063", e.get("source", f0), n, "referral " + val, context=e["dn"]))
    if root is not None:
        for fp in srv["files"]:
            p = Path(fp)
            if p.exists() and world_readable(p) and rp is not None:
                out.append(finding("LDX-024", fp, 0, "mode " + oct(file_mode(p) or 0), context=ctx))
    return out
