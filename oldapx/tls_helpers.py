from __future__ import annotations

import re
from typing import List

# ═══════════════════════════════════════════════════════════════
# TLS HELPERS
# ═══════════════════════════════════════════════════════════════


_WEAK_CIPHER_PARTS = {"NULL", "ENULL", "ANULL", "EXPORT", "EXP", "EXPORT40", "EXPORT56", "RC4",
                      "DES", "3DES", "CBC3", "MD5", "LOW", "ADH", "AECDH", "ANON", "SSLV3",
                      "RC2", "IDEA", "ARCFOUR", "ARCFOUR128", "SSL3.0", "SEED", "TLS1.0"}

def weak_cipher_tokens(suite: str) -> List[str]:
    """Return enabled (non-negated) weak tokens in an OpenSSL/GnuTLS/NSS cipher string."""
    hits: List[str] = []
    toks = [t for t in re.split(r"[:,\s]+", suite.strip()) if t]
    negated = {t.lstrip("!-").upper() for t in toks if t[:1] in ("!", "-")}
    for t in toks:
        if t[:1] in ("!", "-"):
            continue
        core = t.lstrip("+").upper()
        if core in ("ALL", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT"):
            if not {"ANULL", "ENULL"} <= negated and "NULL" not in negated:
                hits.append(t)
            continue
        parts = set(re.split(r"[-_+]", core)) | {core}
        bad = parts & _WEAK_CIPHER_PARTS
        if core.startswith("VERS-") and core not in ("VERS-TLS1.2", "VERS-TLS1.3", "VERS-ALL"):
            bad = {core}
        if bad and not (bad <= negated):
            hits.append(t)
    return hits

def weak_tls_proto(value: str) -> bool:
    v = value.strip().lower()
    try:
        f = float(v)
        return f < 3.3
    except ValueError:
        pass
    return bool(re.search(r"ssl|tls1(\.0|\.1)?$|tlsv1(\.0|\.1)?$|tls1_0|tls1_1", v))

def is_cleartext_uri(uri: str) -> bool:
    return uri.strip().lower().startswith("ldap://")

def is_loopback_uri(uri: str) -> bool:
    m = re.match(r"^ldaps?://([^/:]*)", uri.strip().lower())
    host = m.group(1) if m else ""
    return host in ("localhost", "127.0.0.1", "[::1]", "::1") or host.startswith("127.")

def split_uris(v: str) -> List[str]:
    return [u for u in re.split(r"[\s,]+", v.strip().strip("\"'")) if u]
