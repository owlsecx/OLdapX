from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional

from .acl_engine import analyze_acls, classify_who
from .file_helpers import file_mode, group_or_world_readable, mask, short, world_readable
from .password_schemes import classify_password
from .rule_catalog import finding
from .server_model import data_databases, db_label, db_suffix, dfirst, dget, frontend_dirs
from .tls_helpers import is_cleartext_uri, weak_cipher_tokens, weak_tls_proto
from .tokenizer import kv_options, strip_index, tokenize

# ═══════════════════════════════════════════════════════════════
# ANALYZER — OPENLDAP SERVER
# ═══════════════════════════════════════════════════════════════


def _first_file(srv: Dict[str, Any]) -> str:
    return srv["files"][0] if srv["files"] else srv["label"]

def _any_value_contains(dirs: List[Dict[str, Any]], key: str, word: str) -> bool:
    for d in dget(dirs, key):
        if word.lower() in [t.lower() for t in tokenize(d["value"])]:
            return True
    return False

def analyze_openldap(srv: Dict[str, Any], root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    front = frontend_dirs(srv)
    every = list(front)
    for db in srv["databases"]:
        every.extend(db["directives"])
    f0 = _first_file(srv)
    ctx_g = srv["label"]

    # ── bind / authentication ──
    require_authc = any(_any_value_contains([d], "require", "authc") or
                        _any_value_contains([d], "require", "strong") or
                        _any_value_contains([d], "require", "sasl")
                        for d in dget(every, "require"))
    if not _any_value_contains(front, "disallow", "bind_anon"):
        anchor = dfirst(front, "disallow")
        out.append(finding("LDX-001", anchor["file"] if anchor else f0,
                           anchor["line"] if anchor else 0,
                           ("disallow " + anchor["value"]) if anchor else "no 'disallow bind_anon' / olcDisallows",
                           context=ctx_g, severity="medium" if require_authc else None,
                           detail=None if not require_authc else
                           "bind_anon is not disallowed; 'require authc' limits impact but anonymous "
                           "bind still succeeds and leaks RootDSE/namespace details."))
    for d in dget(front, "allow"):
        toks = [t.lower() for t in tokenize(d["value"])]
        if "bind_anon_cred" in toks or "bind_anon_dn" in toks:
            out.append(finding("LDX-002", d["file"], d["line"], "allow " + d["value"], context=ctx_g))
        if "bind_v2" in toks:
            out.append(finding("LDX-003", d["file"], d["line"], "allow " + d["value"], context=ctx_g))
    if not require_authc and data_databases(srv):
        out.append(finding("LDX-004", f0, 0, "no 'require authc' / olcRequires: authc", context=ctx_g))
    for d in dget(front, "authz-regexp"):
        toks = tokenize(d["value"])
        pat = toks[0] if toks else ""
        if re.fullmatch(r"\^?\(?\.\*\)?\$?", pat) or re.search(r"cn=\(?\.\*\)?,cn=auth", pat, re.I) \
                and not re.search(r"cn=(gssapi|external|digest-md5|scram)", pat, re.I):
            out.append(finding("LDX-005", d["file"], d["line"], "authz-regexp " + short(d["value"], 100),
                               context=ctx_g))
    for d in dget(front, "authz-policy"):
        if d["value"].strip().lower() in ("any", "all", "both"):
            out.append(finding("LDX-006", d["file"], d["line"], "authz-policy " + d["value"], context=ctx_g))

    # ── transport ──
    cert = dfirst(front, "tlscertificatefile")
    key = dfirst(front, "tlscertificatekeyfile")
    ca = dfirst(front, "tlscacertificatefile") or dfirst(front, "tlscacertificatepath")
    if cert is None:
        out.append(finding("LDX-010", f0, 0, "TLSCertificateFile / olcTLSCertificateFile not set",
                           context=ctx_g))
    elif ca is None:
        out.append(finding("LDX-016", cert["file"], cert["line"], "TLSCertificateFile " + cert["value"],
                           context=ctx_g))
    if key is not None and root is not None:
        kp = Path(key["value"].strip().strip("\"'"))
        kp = root / str(kp).lstrip("/") if kp.is_absolute() else kp
        if kp.exists() and group_or_world_readable(kp):
            m = file_mode(kp) or 0
            sev = "high" if m & stat.S_IROTH else "medium"
            out.append(finding("LDX-015", str(kp), 0, "mode " + oct(m), context=ctx_g, severity=sev))
    secs = dget(every, "security")
    strong_sec = False
    for d in secs:
        opts = kv_options(d["value"])
        for k in ("tls", "ssf", "transport", "simple_bind", "update_tls", "update_ssf"):
            try:
                if int(opts.get(k, "0") or "0") >= 128 and k in ("tls", "ssf", "transport", "simple_bind"):
                    strong_sec = True
            except ValueError:
                continue
    if not strong_sec:
        if secs:
            d = secs[0]
            out.append(finding("LDX-011", d["file"], d["line"], "security " + d["value"], context=ctx_g,
                               detail="olcSecurity is set but no tls/ssf/simple_bind factor >= 128."))
        else:
            out.append(finding("LDX-011", f0, 0, "no 'security tls=128' / olcSecurity", context=ctx_g))
    for d in dget(front, "tlsciphersuite"):
        bad = weak_cipher_tokens(d["value"])
        if bad:
            out.append(finding("LDX-013", d["file"], d["line"], "TLSCipherSuite " + d["value"],
                               context=ctx_g, detail="Weak tokens enabled: " + ", ".join(bad[:8])))
    pm = dfirst(front, "tlsprotocolmin")
    if pm is not None and weak_tls_proto(pm["value"]):
        out.append(finding("LDX-014", pm["file"], pm["line"], "TLSProtocolMin " + pm["value"], context=ctx_g))
    elif pm is None and cert is not None:
        out.append(finding("LDX-014", cert["file"], 0, "TLSProtocolMin not set", context=ctx_g,
                           severity="low",
                           detail="TLSProtocolMin is unset; older libraries default to accepting TLS 1.0."))

    # ── credentials ──
    for db in srv["databases"]:
        ctx = "database " + db_label(db)
        for d in dget(db["directives"], "rootpw"):
            st, sch = classify_password(d["value"].strip().strip("\"'"))
            ev = "rootpw " + (mask(d["value"]) if st == "cleartext" else d["value"][:24] + "…")
            if st == "cleartext":
                out.append(finding("LDX-020", d["file"], d["line"], ev, context=ctx))
            elif st == "weak":
                out.append(finding("LDX-021", d["file"], d["line"], ev, context=ctx,
                                   detail="rootpw scheme {" + sch + "} is weak."))
            if db["type"] == "config":
                out.append(finding("LDX-023", d["file"], d["line"], "olcRootPW on {0}config", context=ctx))
    for d in dget(srv["global"], "rootpw"):
        st, _s = classify_password(d["value"])
        if st == "cleartext":
            out.append(finding("LDX-020", d["file"], d["line"], "rootpw " + mask(d["value"]), context=ctx_g))
    for d in dget(every, "password-hash"):
        schemes = [s.strip("{}").upper() for s in tokenize(d["value"])]
        weak = [s for s in schemes if classify_password("{" + s + "}x")[0] in ("weak", "cleartext")]
        if weak:
            out.append(finding("LDX-022", d["file"], d["line"], "password-hash " + d["value"], context=ctx_g,
                               detail="Weak schemes: " + ", ".join("{" + w + "}" for w in weak)))
    has_secret = bool(dget(every, "rootpw")) or any("credentials=" in d["value"].lower()
                                                     for d in dget(every, "syncrepl"))
    if has_secret and root is not None:
        for fp in srv["files"] + srv.get("secret_files", []):
            p = Path(fp)
            if p.exists() and world_readable(p):
                out.append(finding("LDX-024", fp, 0, "mode " + oct(file_mode(p) or 0), context=ctx_g))
                break
    ddbs = data_databases(srv)
    has_ppolicy = any("ppolicy" in db["overlays"] for db in srv["databases"])
    if ddbs and not has_ppolicy:
        out.append(finding("LDX-025", f0, 0, "no 'overlay ppolicy' on any database", context=ctx_g))
    elif has_ppolicy:
        for db in srv["databases"]:
            if "ppolicy" not in db["overlays"]:
                continue
            hc = dfirst(db["directives"], "ppolicy_hash_cleartext")
            if hc is None or hc["value"].strip().lower() in ("false", "no", "off"):
                out.append(finding("LDX-026", hc["file"] if hc else db["file"],
                                   hc["line"] if hc else db["line"],
                                   ("ppolicy_hash_cleartext " + hc["value"]) if hc else
                                   "ppolicy_hash_cleartext not set (default FALSE)",
                                   context="database " + db_label(db)))

    # ── ACLs ──
    front_acls = dget(front, "access")
    for db in srv["databases"]:
        if db["type"] == "frontend":
            continue
        acls = dget(db["directives"], "access")
        ctx = "database " + db_label(db)
        if db["type"] in ("config",):
            if acls:
                analyze_acls(acls, ctx, out, db["type"])
            continue
        if db["type"] == "monitor":
            if not acls and not front_acls:
                out.append(finding("LDX-037", db["file"], db["line"], "database monitor without ACLs",
                                   context=ctx))
            elif acls:
                analyze_acls(acls, ctx, out, "monitor")
            continue
        if not acls and not front_acls:
            out.append(finding("LDX-033", db["file"], db["line"], "database " + db["type"] +
                               " " + db_suffix(db) + " has no access directives", context=ctx))
        else:
            analyze_acls(acls + front_acls, ctx, out, db["type"])
    if not ddbs and front_acls:
        analyze_acls(front_acls, "frontend", out, "frontend")

    # ── limits ──
    def _limit_scan(key: str, rule: str) -> None:
        dirs = dget(every, key)
        if not dirs:
            out.append(finding(rule, f0, 0, key + " not set (default " +
                               ("500" if key == "sizelimit" else "3600s") + " soft only, clients may raise "
                               "to hard limit)", context=ctx_g, severity="info"))
            return
        for d in dirs:
            if "unlimited" in d["value"].lower() or d["value"].strip() in ("-1", "0"):
                out.append(finding(rule, d["file"], d["line"], key + " " + d["value"], context=ctx_g))
    _limit_scan("sizelimit", "LDX-040")
    _limit_scan("timelimit", "LDX-041")
    for d in dget(every, "limits"):
        toks = tokenize(strip_index(d["value"]))
        if not toks:
            continue
        sel = toks[0].lower()
        broad = sel in ("*", "anonymous", "users", "dn.regex=.*", "dn=.*", "dn.regex=^.*$") or \
            classify_who(toks[0]) in ("everyone", "anonymous", "users")
        unl = [t for t in toks[1:] if "unlimited" in t.lower() or t.endswith("=-1")]
        if broad and unl:
            out.append(finding("LDX-042", d["file"], d["line"], "limits " + short(d["value"], 120),
                               context=ctx_g, severity="high" if sel in ("*", "anonymous") else None,
                               detail="Selector '" + toks[0] + "' receives " + ", ".join(unl[:4])))
    it = dfirst(front, "idletimeout")
    if it is None or it["value"].strip() in ("0", ""):
        out.append(finding("LDX-043", it["file"] if it else f0, it["line"] if it else 0,
                           "idletimeout " + (it["value"] if it else "unset"), context=ctx_g))

    # ── replication ──
    for db in srv["databases"]:
        ctx = "database " + db_label(db)
        for d in dget(db["directives"], "syncrepl"):
            opts = kv_options(strip_index(d["value"]))
            prov = opts.get("provider", "")
            st = opts.get("starttls", "no").lower()
            ev = "syncrepl rid=" + opts.get("rid", "?") + " provider=" + prov
            if is_cleartext_uri(prov) and st not in ("yes", "critical"):
                out.append(finding("LDX-050", d["file"], d["line"], ev + " starttls=" + st, context=ctx))
            if opts.get("credentials"):
                out.append(finding("LDX-051", d["file"], d["line"],
                                   ev + " credentials=" + mask(opts["credentials"]), context=ctx))
            rq = opts.get("tls_reqcert", "").lower()
            if rq in ("never", "allow", "try"):
                out.append(finding("LDX-052", d["file"], d["line"], ev + " tls_reqcert=" + rq, context=ctx,
                                   severity="medium" if rq == "try" else None))
            bm = opts.get("bindmethod", "simple").lower()
            if bm == "simple" and (is_cleartext_uri(prov) and st not in ("yes", "critical")):
                out.append(finding("LDX-053", d["file"], d["line"], ev + " bindmethod=simple", context=ctx,
                                   severity="medium",
                                   detail="Simple (password) bind over an unprotected replication channel."))
            elif not opts.get("binddn") and bm == "simple":
                out.append(finding("LDX-053", d["file"], d["line"], ev + " (no binddn)", context=ctx))
        for d in dget(db["directives"], "updateref"):
            if is_cleartext_uri(d["value"]):
                out.append(finding("LDX-063", d["file"], d["line"], "updateref " + d["value"], context=ctx))
    for d in dget(every, "referral"):
        if is_cleartext_uri(d["value"]):
            out.append(finding("LDX-063", d["file"], d["line"], "referral " + d["value"], context=ctx_g))

    # ── hardening ──
    ll = dget(front, "loglevel")
    if not ll or all(d["value"].strip().lower() in ("0", "none", "") for d in ll):
        a = ll[0] if ll else None
        out.append(finding("LDX-060", a["file"] if a else f0, a["line"] if a else 0,
                           "loglevel " + (a["value"] if a else "unset"), context=ctx_g))
    for d in dget(front, "sasl-secprops"):
        v = d["value"].lower()
        if v.strip() == "none" or re.search(r"minssf=0\b", v) or "noplain" not in v:
            out.append(finding("LDX-061", d["file"], d["line"], "sasl-secprops " + d["value"], context=ctx_g))
    return out
