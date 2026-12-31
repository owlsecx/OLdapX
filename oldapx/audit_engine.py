from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __version__, __website__
from .analyze_389 import analyze_389
from .analyze_apacheds import analyze_apacheds
from .analyze_client import analyze_client, analyze_default_slapd, analyze_secret_file
from .analyze_ldif_data import analyze_ldif_data
from .analyze_openldap import analyze_openldap
from .client_parser import parse_client_conf
from .discovery import _CLIENT_NAMES, _SECRET_NAMES, discover
from .ds_models import entries_server
from .file_helpers import read_text
from .finding_model import SEVERITIES, _SEV_PENALTY, norm_sev, sev_rank
from .ldif_parser import classify_ldif, parse_ldif
from .server_model import cnconfig_from_entries, parse_slapd_conf, parse_slapd_d
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def _target(kind: str, label: str, files: List[str]) -> Dict[str, Any]:
    return {"kind": kind, "label": label, "files": files}

def audit_ldif_file(p: Path, root: Optional[Path], targets: List[Dict[str, Any]],
                    errors: List[str], force: str = "") -> List[Dict[str, Any]]:
    t = read_text(p)
    if t is None:
        errors.append("unreadable or too large: " + str(p)); return []
    try:
        entries = parse_ldif(t, str(p))
    except Exception as e:                       # pragma: no cover - parser is tolerant
        errors.append("LDIF parse error in " + str(p) + ": " + str(e)); return []
    if not entries:
        errors.append("no LDIF entries in " + str(p)); return []
    kind = force or classify_ldif(entries)
    out: List[Dict[str, Any]] = []
    if kind == "cnconfig":
        srv = cnconfig_from_entries(entries, "OpenLDAP cn=config (" + p.name + ")")
        targets.append(_target("openldap-cnconfig", srv["label"], srv["files"] or [str(p)]))
        out.extend(analyze_openldap(srv, root))
    elif kind == "389ds":
        ipa = any("ipa" in e["dn"].lower() for e in entries[:400])
        label = ("FreeIPA / 389-ds" if ipa else "389 Directory Server") + " (" + p.name + ")"
        srv = entries_server("389ds", entries, label)
        targets.append(_target("389ds", label, [str(p)]))
        out.extend(analyze_389(srv, root))
    elif kind == "apacheds":
        srv = entries_server("apacheds", entries, "ApacheDS config (" + p.name + ")")
        targets.append(_target("apacheds", srv["label"], [str(p)]))
        out.extend(analyze_apacheds(srv, root))
    # password material can appear in any LDIF (also in dse.ldif / config.ldif)
    data = analyze_ldif_data(entries, str(p))
    if kind == "data":
        targets.append(_target("ldif-data", "LDIF data (" + p.name + ", " + str(len(entries)) + " entries)",
                               [str(p)]))
    out.extend(data)
    return out

def audit_slapd_conf(p: Path, root: Optional[Path], targets: List[Dict[str, Any]],
                     errors: List[str]) -> List[Dict[str, Any]]:
    t = read_text(p)
    if t is None:
        errors.append("unreadable or too large: " + str(p)); return []
    srv = parse_slapd_conf(t, str(p), root=root)
    errors.extend(srv["notes"])
    targets.append(_target("openldap-slapdconf", "OpenLDAP slapd.conf (" + str(p) + ")", srv["files"]))
    return analyze_openldap(srv, root)

def audit_slapd_d(p: Path, root: Optional[Path], targets: List[Dict[str, Any]],
                  errors: List[str]) -> List[Dict[str, Any]]:
    srv = parse_slapd_d(p)
    if srv is None:
        errors.append("no readable cn=config LDIF under " + str(p)); return []
    errors.extend(srv["notes"])
    targets.append(_target("openldap-slapdd", srv["label"], srv["files"]))
    return analyze_openldap(srv, root)

def audit_client_file(p: Path, root: Optional[Path], targets: List[Dict[str, Any]],
                      errors: List[str]) -> List[Dict[str, Any]]:
    t = read_text(p)
    if t is None:
        errors.append("unreadable or too large: " + str(p)); return []
    conf = parse_client_conf(t, str(p))
    targets.append(_target("client-" + conf["flavor"], "LDAP client " + conf["flavor"] + " (" + str(p) + ")",
                           [str(p)]))
    return analyze_client(conf, root)

def audit_secret(p: Path, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    targets.append(_target("client-secret", "secret file (" + str(p) + ")", [str(p)]))
    return analyze_secret_file(p)

def audit_defaults(p: Path, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    targets.append(_target("slapd-defaults", "slapd service defaults (" + str(p) + ")", [str(p)]))
    return analyze_default_slapd(read_text(p) or "", str(p))

def audit_path_auto(p: Path, root: Optional[Path], targets: List[Dict[str, Any]],
                    errors: List[str], hint_kind: str = "") -> List[Dict[str, Any]]:
    """Dispatch an explicitly supplied path based on hint and content sniffing."""
    if not p.exists():
        errors.append("not found: " + str(p)); return []
    if p.is_dir():
        if hint_kind in ("slapd", "") and (p.name == "slapd.d" or any(p.glob("cn=config*"))):
            return audit_slapd_d(p, root, targets, errors)
        return run_tree(p, targets, errors)
    name = p.name.lower()
    if hint_kind == "client":
        return audit_client_file(p, root, targets, errors)
    if hint_kind == "ldif" or name.endswith(".ldif"):
        return audit_ldif_file(p, root, targets, errors)
    if hint_kind == "slapd":
        t = read_text(p) or ""
        if re.search(r"^dn:", t, re.M | re.I):
            return audit_ldif_file(p, root, targets, errors)
        return audit_slapd_conf(p, root, targets, errors)
    if name in _SECRET_NAMES:
        return audit_secret(p, targets)
    if name in _CLIENT_NAMES:
        return audit_client_file(p, root, targets, errors)
    if name == "slapd" and p.parent.name in ("default", "sysconfig"):
        return audit_defaults(p, targets)
    t = read_text(p) or ""
    if re.search(r"^dn:", t, re.M | re.I):
        return audit_ldif_file(p, root, targets, errors)
    if re.search(r"^\s*(database|rootdn|suffix|access\s+to)\b", t, re.M | re.I):
        return audit_slapd_conf(p, root, targets, errors)
    return audit_client_file(p, root, targets, errors)

def run_tree(root: Path, targets: List[Dict[str, Any]], errors: List[str]) -> List[Dict[str, Any]]:
    found = discover(root)
    out: List[Dict[str, Any]] = []
    for p in found["slapd_conf"]:
        out.extend(audit_slapd_conf(p, root, targets, errors))
    for p in found["slapd_d"]:
        out.extend(audit_slapd_d(p, root, targets, errors))
    for p in found["ldif"]:
        out.extend(audit_ldif_file(p, root, targets, errors))
    for p in found["client"]:
        out.extend(audit_client_file(p, root, targets, errors))
    for p in found["secret"]:
        out.extend(audit_secret(p, targets))
    for p in found["default"]:
        out.extend(audit_defaults(p, targets))
    return out

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: set = set()
    out: List[Dict[str, Any]] = []
    for f in findings:
        k = (f["rule"], f["file"], f["line"], f["evidence"], f["context"])
        if k in seen:
            continue
        seen.add(k); out.append(f)
    out.sort(key=lambda x: (-sev_rank(x["severity"]), x["rule"], x["file"], x["line"]))
    return out

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = 0.0
    per_rule: Dict[str, int] = {}
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        p = _SEV_PENALTY.get(f["severity"], 0)
        penalty += p if n == 0 else p / 4.0
        per_rule[f["rule"]] = n + 1
    score = max(0, int(round(100 - penalty)))
    crit = any(f["severity"] == "critical" for f in findings)
    if score >= 90 and not crit:
        g = "A"
    elif score >= 75 and not crit:
        g = "B"
    elif score >= 60:
        g = "C"
    elif score >= 40:
        g = "D"
    else:
        g = "F"
    if crit and g in ("A", "B", "C"):
        g = "D"
    return score, g

def count_findings(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts

def build_report(findings: List[Dict[str, Any]], targets: List[Dict[str, Any]],
                 errors: List[str], source: str = "", elapsed: float = 0.0) -> Dict[str, Any]:
    ff = dedupe(findings)
    score, grade = compute_score(ff)
    counts = count_findings(ff)
    return {
        "tool": "OLdapX", "version": __version__, "author": __author__, "website": __website__,
        "generated": stamp(utc=True) + " UTC", "source": source, "elapsed": round(elapsed, 3),
        "targets": targets, "errors": errors, "findings": ff, "counts": counts,
        "score": score, "grade": grade,
    }

def filter_report(rep: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    r = dict(rep)
    ms = sev_rank(norm_sev(min_sev))
    r["findings"] = [f for f in rep["findings"] if sev_rank(f["severity"]) >= ms]
    r["min_severity"] = norm_sev(min_sev)
    return r

def run_audit(root: Optional[str] = None, slapd: Optional[List[str]] = None,
              ldif: Optional[List[str]] = None, ldap_conf: Optional[List[str]] = None,
              extra: Optional[List[str]] = None) -> Dict[str, Any]:
    t0 = time.time()
    targets: List[Dict[str, Any]] = []
    errors: List[str] = []
    out: List[Dict[str, Any]] = []
    rp = Path(root).expanduser() if root else None
    src: List[str] = []
    if rp is not None:
        src.append("root=" + str(rp))
        if not rp.is_dir():
            errors.append("root is not a directory: " + str(rp))
        else:
            out.extend(run_tree(rp, targets, errors))
    for f in slapd or []:
        src.append("slapd=" + f)
        out.extend(audit_path_auto(Path(f).expanduser(), rp, targets, errors, "slapd"))
    for f in ldif or []:
        src.append("ldif=" + f)
        out.extend(audit_path_auto(Path(f).expanduser(), rp, targets, errors, "ldif"))
    for f in ldap_conf or []:
        src.append("ldap-conf=" + f)
        out.extend(audit_path_auto(Path(f).expanduser(), rp, targets, errors, "client"))
    for f in extra or []:
        src.append(f)
        out.extend(audit_path_auto(Path(f).expanduser(), rp, targets, errors))
    rep = build_report(out, targets, errors, "; ".join(src), time.time() - t0)
    rep["root"] = str(rp) if rp is not None else ""
    return rep
