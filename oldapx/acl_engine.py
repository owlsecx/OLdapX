from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .file_helpers import short
from .rule_catalog import finding
from .tokenizer import strip_index, tokenize

# ═══════════════════════════════════════════════════════════════
# ACL ENGINE (OpenLDAP access / olcAccess)
# ═══════════════════════════════════════════════════════════════


SENSITIVE_ATTRS = {
    "userpassword", "shadowlastchange", "shadowexpire", "shadowmax", "shadowmin",
    "shadowwarning", "shadowinactive", "sambantpassword", "sambalmpassword",
    "sambapasswordhistory", "krbprincipalkey", "krbextradata", "ipanthash",
    "authpassword", "pwdhistory", "unicodepwd", "ipaprivatekey", "krbpwdhistory",
}

_LEVELS: Dict[str, int] = {"none": 0, "0": 0, "disclose": 1, "auth": 2, "compare": 3,
                          "search": 4, "read": 5, "write": 6, "add": 6, "delete": 6,
                          "manage": 7}
_LEVEL_NAMES = {0: "none", 1: "disclose", 2: "auth", 3: "compare", 4: "search",
                5: "read", 6: "write", 7: "manage"}
_CONTROLS = {"stop", "continue", "break"}

def _priv_level(tok: str) -> Optional[int]:
    """Map an access token (named level or =/+/- privilege string) to a rank."""
    t = tok.strip().lower()
    if t.startswith("self") and t[4:] in _LEVELS:
        return _LEVELS[t[4:]]
    if t.startswith("realself") and t[8:] in _LEVELS:
        return _LEVELS[t[8:]]
    if t in _LEVELS:
        return _LEVELS[t]
    if t[:1] in ("=", "+") and len(t) > 1 and re.fullmatch(r"[=+][mwrscxdaz0]+", t):
        p = t[1:]
        if "m" in p:
            return 7
        if any(c in p for c in "wazd"):
            return 6
        if "r" in p:
            return 5
        if "s" in p:
            return 4
        if "c" in p:
            return 3
        if "x" in p:
            return 2
        if "d" in p:
            return 1
        return 0
    if t.startswith("-") and re.fullmatch(r"-[mwrscxdaz0]+", t):
        return 0
    return None

def classify_who(who: str) -> str:
    """everyone | anonymous | users | self | specific."""
    w = who.strip()
    wl = w.lower()
    if wl in ("*", "dn=*", "dn.regex=.*", 'dn.regex=".*"', "dn=.*", 'dn=".*"',
              "dn.regex=^.*$", 'dn.regex="^.*$"', "dn.subtree=\"\"", 'dn.subtree=""'):
        return "everyone"
    if re.match(r'^dn(\.regex)?="?\^?\.\*\$?"?$', wl):
        return "everyone"
    if wl == "anonymous":
        return "anonymous"
    if wl == "users":
        return "users"
    if wl in ("self", "realself") or wl.startswith("self.") or wl.startswith("realself."):
        return "self"
    return "specific"

def parse_acl(text: str) -> Dict[str, Any]:
    """Parse 'to WHAT by WHO ACCESS [control] ...' into a structured rule.

    Returns {'what': str, 'dn': str, 'attrs': [..] or None, 'filter': str,
             'clauses': [{'who', 'who_class', 'level', 'level_name', 'control', 'raw'}],
             'valid': bool}
    """
    v = strip_index(text)
    toks = tokenize(v)
    rule: Dict[str, Any] = {"what": "", "dn": "*", "attrs": None, "filter": "",
                            "clauses": [], "valid": False, "raw": v}
    if not toks:
        return rule
    i = 0
    if toks[0].lower() == "to":
        i = 1
    what: List[str] = []
    while i < len(toks) and toks[i].lower() != "by":
        what.append(toks[i]); i += 1
    rule["what"] = " ".join(what)
    for w in what:
        wl = w.lower()
        if wl.startswith(("attrs=", "attr=")):
            rule["attrs"] = [a.strip().lower() for a in w.split("=", 1)[1].split(",") if a.strip()]
        elif wl.startswith("filter="):
            rule["filter"] = w.split("=", 1)[1]
        elif wl.startswith("dn") and "=" in wl:
            rule["dn"] = w
        elif wl == "*":
            rule["dn"] = "*"
    while i < len(toks):
        if toks[i].lower() != "by":
            i += 1; continue
        i += 1
        who_parts: List[str] = []
        level: Optional[int] = None
        control = ""
        raw: List[str] = ["by"]
        while i < len(toks) and toks[i].lower() != "by":
            t = toks[i]
            raw.append(t)
            lv = _priv_level(t)
            if level is None and lv is not None and who_parts:
                level = lv
            elif who_parts and t.lower() in _CONTROLS:
                control = t.lower()
            elif level is None and not control:
                who_parts.append(t)
            i += 1
        if not who_parts:
            continue
        if level is None:
            level = 0        # OpenLDAP grants nothing when the access is left out
        who = who_parts[0]
        rule["clauses"].append({
            "who": " ".join(who_parts), "who_class": classify_who(who),
            "level": level, "level_name": _LEVEL_NAMES.get(level, str(level)),
            "control": control, "raw": " ".join(raw),
        })
    rule["valid"] = bool(rule["clauses"]) or bool(what)
    return rule

def acl_targets_sensitive(rule: Dict[str, Any], protected: set) -> List[str]:
    """Sensitive attributes this rule effectively governs (given earlier rules)."""
    attrs = rule["attrs"]
    if attrs is None:
        return sorted(SENSITIVE_ATTRS - protected)
    hits: List[str] = []
    for a in attrs:
        a2 = a.lstrip("!@")
        if a2 in ("*", "entry", "children"):
            if a2 == "*":
                hits.extend(sorted(SENSITIVE_ATTRS - protected))
            continue
        if a2 in SENSITIVE_ATTRS:
            hits.append(a2)
        if a2 in ("@shadowaccount", "shadowaccount"):
            hits.extend(x for x in SENSITIVE_ATTRS if x.startswith("shadow"))
    return sorted(set(hits))

def _effective_clauses(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Clauses that can actually be reached: stop at the first catch-all '*' clause."""
    out: List[Dict[str, Any]] = []
    for c in rule["clauses"]:
        out.append(c)
        if c["who_class"] == "everyone" and c["control"] != "continue" and c["control"] != "break":
            break
    return out

# The root DSE and the schema are meant to be read by everybody
_PUBLIC_ENTRY_RE = re.compile(r'^dn(\.(base|exact|baseobject))?=(cn=subschema)?$', re.I)


def analyze_acls(acls: List[Dict[str, Any]], ctx: str, out: List[Dict[str, Any]],
                 dbtype: str = "") -> None:
    """Evaluate an ordered list of access directives for one database."""
    protected: set = set()
    for d in acls:
        rule = parse_acl(d["value"])
        if not rule["valid"]:
            continue
        broad_dn = rule["dn"] in ("*", "") or rule["dn"].lower().startswith(("dn.subtree", "dn.children",
                                                                              "dn.regex"))
        sens = acl_targets_sensitive(rule, protected)
        if dbtype == "monitor" or _PUBLIC_ENTRY_RE.match(rule["dn"]):
            sens = []           # these entries hold no passwords
        # 'by * break' hands the decision to the next rules, so nothing is protected yet
        passes_on = any(c["who_class"] == "everyone" and c["control"] == "break"
                        for c in _effective_clauses(rule))
        catch_all = rule["attrs"] is None and rule["dn"] == "*" and not rule["filter"]
        for c in _effective_clauses(rule):
            wc = c["who_class"]; lv = c["level"]
            ev = short("access " + rule["raw"], 160)
            if wc in ("everyone", "anonymous") and lv >= 6:
                out.append(finding("LDX-030", d["file"], d["line"], ev, context=ctx,
                                   detail="'" + c["raw"] + "' grants " + c["level_name"]
                                   + " to " + wc + " on '" + (rule["what"] or "*") + "'."))
            if sens and wc in ("everyone", "anonymous", "users"):
                if wc == "users" and lv >= 6:
                    out.append(finding("LDX-032", d["file"], d["line"], ev, context=ctx,
                                       detail="Any authenticated user gets " + c["level_name"]
                                       + " on " + ", ".join(sens[:6])))
                elif wc == "users" and rule["attrs"] is None:
                    pass        # 'to * by users read' is ordinary directory browsing
                elif lv >= 5 or (lv >= 3 and "userpassword" in sens):
                    sev = "high" if lv >= 4 else "medium"
                    out.append(finding("LDX-031", d["file"], d["line"], ev, context=ctx, severity=sev,
                                       detail=wc + " receives " + c["level_name"] + " on "
                                       + ", ".join(sens[:6])
                                       + (" (rule is catch-all and no earlier rule protects them)"
                                          if rule["attrs"] is None else "")))
            if catch_all and wc in ("everyone", "anonymous") and 4 <= lv < 6:
                if dbtype in ("monitor", "config"):
                    out.append(finding("LDX-037", d["file"], d["line"], ev, context=ctx))
                else:
                    out.append(finding("LDX-034", d["file"], d["line"], ev, context=ctx))
            if re.search(r'dn(\.regex)?="?\.\*"?$', c["who"], re.I) and wc != "everyone":
                out.append(finding("LDX-035", d["file"], d["line"], ev, context=ctx))
        if rule["attrs"] is not None and broad_dn and not rule["filter"] and not passes_on:
            for a in rule["attrs"]:
                a2 = a.lstrip("!@")
                if a2 in SENSITIVE_ATTRS:
                    protected.add(a2)
        if catch_all and not passes_on:
            protected |= SENSITIVE_ATTRS
        if rule["dn"].lower().startswith("dn.regex") and rule["dn"].lower().rstrip('"').endswith(".*"):
            out.append(finding("LDX-035", d["file"], d["line"], short(rule["raw"], 160), context=ctx,
                               detail="Target selector " + rule["dn"] + " matches every DN."))
