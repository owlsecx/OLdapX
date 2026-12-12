from __future__ import annotations

import re
from typing import Tuple

# ═══════════════════════════════════════════════════════════════
# PASSWORD SCHEME CLASSIFIER
# ═══════════════════════════════════════════════════════════════


_SCHEME_RE = re.compile(r"^\{([A-Za-z0-9._+-]+)\}(.*)$", re.S)

WEAK_SCHEMES = {"MD5", "SMD5", "SHA", "SHA1", "CLEARTEXT", "CLEAR", "PLAIN", "NS-MTA-MD5",
                "LANMAN", "NTLM", "MD4", "UNIX", "CRYPT16"}
MEDIUM_SCHEMES = {"SSHA", "SSHA256", "SSHA384", "SSHA512", "SHA256", "SHA384", "SHA512",
                  "SHA2", "SSHA2"}
STRONG_SCHEMES = {"ARGON2", "PBKDF2", "PBKDF2-SHA1", "PBKDF2-SHA256", "PBKDF2-SHA512",
                  "PBKDF2_SHA256", "PBKDF2-SHA512", "BSDMD5", "SASL", "K5KEY", "BCRYPT",
                  "SCRYPT", "TOTP1", "PKCS5S2", "PBKDF2_SHA512"}

def classify_crypt(body: str) -> str:
    """Classify a crypt(3) hash string."""
    b = body.strip()
    if b.startswith(("$6$", "$5$", "$y$", "$gy$", "$7$", "$2a$", "$2b$", "$2y$", "$argon2")):
        return "strong"
    if b.startswith("$1$") or b.startswith("$apr1$"):
        return "weak"
    if b.startswith("$"):
        return "medium"
    return "weak"          # traditional DES crypt (13 chars) or garbage

def classify_password(value: str) -> Tuple[str, str]:
    """Return (status, scheme) — status: cleartext | weak | medium | strong | empty."""
    v = value.strip()
    if not v:
        return "empty", ""
    m = _SCHEME_RE.match(v)
    if not m:
        if re.match(r"^\$(1|5|6|y|2[aby])\$", v):
            return classify_crypt(v), "CRYPT"
        return "cleartext", ""
    scheme = m.group(1).upper()
    body = m.group(2)
    if scheme == "CRYPT":
        return classify_crypt(body), scheme
    if scheme in WEAK_SCHEMES:
        return ("cleartext" if scheme in ("CLEARTEXT", "CLEAR", "PLAIN") else "weak"), scheme
    if scheme in MEDIUM_SCHEMES:
        return "medium", scheme
    if scheme in STRONG_SCHEMES or scheme.startswith(("PBKDF2", "ARGON2")):
        return "strong", scheme
    return "medium", scheme

def classify_389_scheme(name: str) -> str:
    n = name.strip().strip("{}").upper()
    if n in ("CLEAR", "CLEARTEXT", "PLAIN"):
        return "cleartext"
    if n in ("SHA", "MD5", "SMD5", "CRYPT", "CRYPT-MD5", "NS-MTA-MD5", "SHA1"):
        return "weak"
    if n in ("SSHA", "SSHA256", "SSHA384", "SSHA512", "SHA256", "SHA384", "SHA512"):
        return "medium"
    return "strong"
