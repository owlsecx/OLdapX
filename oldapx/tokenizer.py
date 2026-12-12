from __future__ import annotations

import re
from typing import Dict, List

# ═══════════════════════════════════════════════════════════════
# TOKENIZER
# ═══════════════════════════════════════════════════════════════


def tokenize(line: str) -> List[str]:
    """Split a slapd.conf-style line honouring double/single quotes.

    Unlike shlex this never raises: an unterminated quote simply runs to EOL.
    """
    out: List[str] = []
    cur: List[str] = []
    quote = ""
    i = 0
    has = False
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and i + 1 < len(line):
                cur.append(line[i + 1]); i += 2; continue
            if ch == quote:
                quote = ""
            else:
                cur.append(ch)
        else:
            if ch in "\"'":
                quote = ch; has = True
            elif ch.isspace():
                if cur or has:
                    out.append("".join(cur)); cur = []; has = False
            else:
                cur.append(ch); has = True
        i += 1
    if cur or has:
        out.append("".join(cur))
    return out

def kv_options(value: str) -> Dict[str, str]:
    """Parse 'key=value key2="v 2"' option strings (syncrepl, olcSecurity...)."""
    opts: Dict[str, str] = {}
    for tok in tokenize(value):
        if "=" in tok:
            k, v = tok.split("=", 1)
            opts[k.strip().lower()] = v.strip()
        elif tok:
            opts[tok.strip().lower()] = ""
    return opts

_IDX_RE = re.compile(r"^\{-?\d+\}")

def strip_index(v: str) -> str:
    return _IDX_RE.sub("", v.strip(), count=1).strip()
