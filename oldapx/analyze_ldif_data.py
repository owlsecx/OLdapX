from __future__ import annotations

from typing import Any, Dict, List

from .file_helpers import mask
from .ldif_parser import attr_values
from .password_schemes import _SCHEME_RE, classify_password
from .rule_catalog import RULES, finding

# ═══════════════════════════════════════════════════════════════
# ANALYZER — LDIF DATA (exposed hashes)
# ═══════════════════════════════════════════════════════════════


def analyze_ldif_data(entries: List[Dict[str, Any]], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_hashes: Dict[str, List[str]] = {}
    counts: Dict[str, int] = {}
    total = 0
    for e in entries:
        dn = e["dn"] or "(no dn)"
        for val, n in attr_values(e, "userPassword") + attr_values(e, "authPassword"):
            total += 1
            st, sch = classify_password(val)
            counts[sch or st] = counts.get(sch or st, 0) + 1
            if st == "cleartext":
                out.append(finding("LDX-080", file, n, dn + " userPassword: " + mask(val), context=dn))
            elif st == "weak":
                out.append(finding("LDX-081", file, n, dn + " userPassword: {" + sch + "}" +
                                   mask(_SCHEME_RE.sub(r"\2", val), 4), context=dn,
                                   detail="Weak scheme {" + sch + "}: " + RULES["LDX-081"]["description"]))
            elif st == "medium":
                out.append(finding("LDX-082", file, n, dn + " userPassword: {" + sch + "}…", context=dn,
                                   severity="medium" if sch.startswith("SSHA") else "low"))
            if st != "empty":
                seen_hashes.setdefault(val.strip(), []).append(dn)
        for val, n in attr_values(e, "sambaLMPassword"):
            if val.strip() and val.strip().upper() not in ("X" * 32, "NO PASSWORD" + "*" * 21):
                out.append(finding("LDX-083", file, n, dn + " sambaLMPassword: " + mask(val, 4), context=dn,
                                   severity="critical", detail="LM hashes are trivially reversible."))
        for val, n in attr_values(e, "sambaNTPassword") + attr_values(e, "ipaNTHash"):
            if val.strip():
                out.append(finding("LDX-083", file, n, dn + " NT hash: " + mask(val, 4), context=dn))
        for attr in ("krbPrincipalKey", "ipaPrivateKey", "ipaSecretKey", "krbMKey"):
            for val, n in attr_values(e, attr):
                out.append(finding("LDX-086", file, n, dn + " " + attr + ": <" + str(len(val)) + " bytes>",
                                   context=dn))
    for h, dns in seen_hashes.items():
        if len(dns) > 1:
            out.append(finding("LDX-085", file, 0, str(len(dns)) + " entries share hash " + mask(h, 6),
                               context=", ".join(dns[:4]) + (" …" if len(dns) > 4 else "")))
    if total:
        out.append(finding("LDX-084", file, 0, str(total) + " password value(s): " +
                           ", ".join(k + "=" + str(v) for k, v in sorted(counts.items())), context="LDIF export"))
    return out
