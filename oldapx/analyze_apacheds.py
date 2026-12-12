from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analyze_openldap import _first_file
from .file_helpers import mask, short
from .ldif_parser import attr_first, attr_values, object_classes
from .password_schemes import classify_password
from .rule_catalog import finding
from .tls_helpers import weak_cipher_tokens

# ═══════════════════════════════════════════════════════════════
# ANALYZER — APACHE DIRECTORY SERVER
# ═══════════════════════════════════════════════════════════════


def analyze_apacheds(srv: Dict[str, Any], root: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    f0 = _first_file(srv)
    ctx = srv["label"]
    anon_seen = False
    ssl_transport = False
    keystore = False
    for e in srv["entries"]:
        src = e.get("source", f0)
        for val, n in attr_values(e, "ads-allowAnonymousAccess"):
            anon_seen = True
            if val.strip().upper() == "TRUE":
                out.append(finding("LDX-001", src, n, "ads-allowAnonymousAccess: " + val, context=e["dn"]))
        keystore = keystore or bool(attr_values(e, "ads-keystoreFile"))
        oc = object_classes(e)
        if "ads-tcptransport" in oc or attr_values(e, "ads-systemPort"):
            port = attr_first(e, "ads-systemPort", "")
            sslv = attr_first(e, "ads-transportEnableSSL", "FALSE").strip().upper()
            addr = attr_first(e, "ads-transportAddress", "0.0.0.0")
            tid = attr_first(e, "ads-transportId", e["dn"])
            if sslv == "TRUE":
                ssl_transport = True
            elif addr not in ("127.0.0.1", "localhost", "::1") and port in ("389", "10389", ""):
                if "ldap" in e["dn"].lower() or "ldap" in tid.lower():
                    out.append(finding("LDX-012", src, e["line"],
                                       "transport " + tid + " " + addr + ":" + (port or "?")
                                       + " ssl=" + sslv, context=e["dn"]))
        for val, n in attr_values(e, "ads-enabledCipherSuites"):
            bad = weak_cipher_tokens(val.replace("_", "-"))
            if bad or re.search(r"rc4|_des_|null|export|md5", val, re.I):
                out.append(finding("LDX-013", src, n, "ads-enabledCipherSuites: " + short(val, 80),
                                   context=e["dn"]))
        for val, n in attr_values(e, "ads-enabledProtocols"):
            if re.fullmatch(r"(SSLv3|TLSv1|TLSv1\.1|SSLv2Hello)", val.strip(), re.I):
                out.append(finding("LDX-014", src, n, "ads-enabledProtocols: " + val, context=e["dn"]))
        for attr, rule in (("ads-maxSizeLimit", "LDX-040"), ("ads-maxTimeLimit", "LDX-041")):
            for val, n in attr_values(e, attr):
                if val.strip() in ("0", "-1"):
                    out.append(finding(rule, src, n, attr + ": " + val, context=e["dn"]))
        for val, n in attr_values(e, "ads-replUseTls"):
            if val.strip().upper() == "FALSE":
                out.append(finding("LDX-050", src, n, "ads-replUseTls: FALSE", context=e["dn"]))
        for val, n in attr_values(e, "ads-replUserPassword"):
            st, _s = classify_password(val)
            if st == "cleartext":
                out.append(finding("LDX-051", src, n, "ads-replUserPassword: " + mask(val), context=e["dn"]))
    if not anon_seen and srv["entries"]:
        out.append(finding("LDX-001", f0, 0, "ads-allowAnonymousAccess not set (ApacheDS default TRUE "
                           "in many releases)", context=ctx, severity="medium"))
    if not ssl_transport and not keystore and srv["entries"]:
        out.append(finding("LDX-010", f0, 0, "no ads-transportEnableSSL: TRUE and no ads-keystoreFile",
                           context=ctx))
    return out
