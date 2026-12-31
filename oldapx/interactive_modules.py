from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __edition__, __license__, __version__, __website__
from .accept import apply_accepted, load_accepted
from .acl_engine import analyze_acls, parse_acl
from .audit_engine import _target, build_report, dedupe, filter_report, run_audit
from .colour_design_system import C, color
from .compare import compare_reports, diff_to_html, load_report, render_diff
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .file_helpers import mask, short
from .finding_model import SEVERITIES, norm_sev, sev_label
from .ldap_probe import probe
from .password_schemes import classify_password
from .render_terminal import render_findings, render_grade, render_report, render_targets
from .report_exporters import offer_export, offer_save
from .rule_catalog import CATEGORIES, RULES
from .rule_listing import render_rules, rules_text
from .self_test import run_demo
from .server_model import directive
from .spinner import run_with_spinner
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None}

def _ask_path(prompt: str, must_exist: bool = True) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if must_exist and not p.exists():
        err("Path not found: " + str(p)); return None
    return p

def _show(rep: Dict[str, Any], categories: Optional[List[str]] = None) -> None:
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    r = filter_report(rep, CONFIG.get("min_severity", "info"))
    _LAST["report"] = r
    if categories:
        render_targets(r)
        render_findings(r, True, categories)
        render_grade(r)
    else:
        render_report(r)
    offer_export(r)

def module_tree() -> None:
    print_header("Audit Offline Directory Tree (--root)")
    hint("Point at an extracted filesystem / config backup (e.g. ./rootfs or /mnt/image).")
    p = _ask_path("Root directory")
    if not p:
        return
    rep = run_with_spinner("Discovering and auditing LDAP artefacts under " + str(p) + " ...",
                           run_audit, root=str(p))
    _show(rep)

def module_server() -> None:
    print_header("Audit Server Config (slapd.conf / slapd.d / dse.ldif)")
    hint("Accepts slapd.conf, a slapd.d directory, cn=config LDIF, 389-ds dse.ldif or ApacheDS config.ldif.")
    p = _ask_path("Path")
    if not p:
        return
    rep = run_with_spinner("Auditing " + str(p) + " ...", run_audit, slapd=[str(p)])
    _show(rep)

def module_ldif() -> None:
    print_header("LDIF Export — Exposed Password Hashes")
    p = _ask_path("LDIF file")
    if not p:
        return
    rep = run_with_spinner("Parsing " + str(p) + " ...", run_audit, ldif=[str(p)])
    _show(rep)

def module_client() -> None:
    print_header("Client Config (ldap.conf / nslcd / pam_ldap / sssd)")
    p = _ask_path("Client config file")
    if not p:
        return
    rep = run_audit(ldap_conf=[str(p)])
    _show(rep)

def module_system() -> None:
    print_header("Local System Scan (read-only)")
    warn("Reads /etc, /opt, /usr/local/etc, /var/lib/dirsrv … — run as root for slapd.d / dse.ldif.")
    if not confirm("Scan the local filesystem now?", True):
        return
    rep = run_with_spinner("Scanning local system ...", run_audit, root="/")
    _show(rep)

def module_acl() -> None:
    print_header("ACL Inspector")
    hint("Paste one olcAccess / 'access to' rule (single line). Empty line to finish.")
    lines: List[str] = []
    while True:
        try:
            ln = input(color("  acl> ", C.CYAN))
        except EOFError:
            break
        if not ln.strip():
            break
        lines.append(ln.strip())
    if not lines:
        return
    for i, text in enumerate(lines):
        rule = parse_acl(text.replace("access ", "", 1) if text.lower().startswith("access ") else text)
        section("Rule " + str(i + 1) + ": " + short(rule["raw"], 70))
        print("  │ what   : " + color(rule["what"] or "*", C.WHITE))
        print("  │ attrs  : " + color(", ".join(rule["attrs"]) if rule["attrs"] else "(all)", C.WHITE))
        if rule["filter"]:
            print("  │ filter : " + color(rule["filter"], C.WHITE))
        rows = [[c["who"], c["who_class"], c["level_name"], c["control"] or "stop"] for c in rule["clauses"]]
        if rows:
            table(["Who", "Class", "Access", "Control"], rows)
        ff: List[Dict[str, Any]] = []
        analyze_acls([directive("access", text, "pasted", i + 1)], "pasted rule", ff)
        if ff:
            for f in dedupe(ff):
                print("  │ " + sev_label(f["severity"]) + " " + f["rule"] + " " + f["title"])
                wrap_print(f["detail"], 8)
        else:
            ok("No risky grants detected in this rule.")

def module_hash() -> None:
    print_header("Password Value Classifier")
    hint("Paste userPassword / rootpw values (e.g. {SSHA}..., {CRYPT}$6$...). Empty line to finish.")
    rows = []
    while True:
        try:
            v = input(color("  pw> ", C.CYAN)).strip()
        except EOFError:
            break
        if not v:
            break
        st, sch = classify_password(v)
        clr = {"cleartext": C.RED + C.BOLD, "weak": C.RED, "medium": C.ORANGE, "strong": C.GREEN}.get(st, C.DIM)
        rows.append([mask(v, 6), sch or "-", color(st, clr)])
    if rows:
        table(["Value", "Scheme", "Verdict"], rows)
        hint("hashcat: {SHA} 101, {SSHA} 111, md5crypt 500, DES crypt 1500, sha512crypt 1800.")

def module_rules() -> None:
    render_rules()
    offer_save(rules_text() + "\n", "oldapx-rules.txt")

def module_probe() -> None:
    print_header("Live Probe (anonymous bind + RootDSE)")
    warn("This connects to a LIVE directory. Only probe servers you own or are authorized to test.")
    host = ask("Target host")
    if not host:
        return
    port_s = ask("Port", str(CONFIG.get("probe_port", 389)))
    try:
        port = int(port_s)
    except ValueError:
        err("Invalid port."); return
    if not confirm("I confirm I am authorized to probe " + host + ":" + str(port), False):
        info("Probe cancelled."); return
    res = run_with_spinner("Probing " + host + ":" + str(port) + " ...", probe, host, port,
                           float(CONFIG.get("probe_timeout", 3.0)))
    render_probe(res)
    if res["findings"]:
        rep = build_report(res["findings"], [_target("probe", host + ":" + str(port), [])], [],
                           "probe=" + host)
        _LAST["report"] = rep
        offer_export(rep)

def render_probe(res: Dict[str, Any]) -> None:
    section("Probe result")
    if res["error"] and not res["connected"]:
        err(res["error"]); return
    print("  │ anonymous bind resultCode : " + color(str(res["bind_code"]), C.CYAN))
    rd = res["rootdse"]
    for k in ("namingcontexts", "supportedldapversion", "supportedsaslmechanisms", "vendorname",
              "vendorversion"):
        if rd.get(k):
            print("  │ " + k.ljust(26) + ": " + color(short(", ".join(rd[k]), 80), C.WHITE))
    print("  │ anonymous one-level entries: " + color(str(res["entries"]), C.CYAN))
    if res["error"]:
        warn(res["error"])
    for f in res["findings"]:
        print("  │ " + sev_label(f["severity"]) + " " + f["rule"] + " " + f["title"])

def module_demo() -> None:
    rc = run_demo(verbose=False)
    if rc:
        err("Self-test exit code " + str(rc))

def module_export() -> None:
    rep = _LAST.get("report")
    if not rep:
        warn("No report yet — run an audit first."); return
    print_header("Export Last Report")
    info(str(len(rep["findings"])) + " findings, score " + str(rep["score"]) + " grade " + rep["grade"])
    offer_export(rep)

def module_compare() -> None:
    print_header("Compare Two Reports")
    hint("Both files are JSON reports saved by OLdapX.")
    a = _ask_path("Older report")
    b = _ask_path("Newer report") if a else None
    if not a or not b:
        return
    try:
        diff = compare_reports(load_report(str(a)), load_report(str(b)))
    except (OSError, ValueError) as e:
        err(str(e)); return
    render_diff(diff)
    print()
    if confirm("Save as HTML?", False):
        offer_save(diff_to_html(diff), "oldapx-comparison.html", ask_first=False)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "mask_secrets" and not CONFIG[k]:
                warn("Secrets will be shown in clear in reports — handle exports carefully.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.5 <= nv <= 30:
                        raise ValueError("timeout must be 0.5–30s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 65535:
                        raise ValueError("value must be 1–65535")
                elif k in ("min_severity",):
                    nv = norm_sev(v, "")
                    if not nv:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                elif k == "fail_on":
                    nv = v.lower() if v.lower() == "none" else norm_sev(v, "")
                    if not nv:
                        raise ValueError("none or one of " + ", ".join(SEVERITIES))
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OLdapX")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    for cat, name in CATEGORIES.items():
        n = sum(1 for r in RULES.values() if r["category"] == cat)
        print(f"  │ {name:<28} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Fully offline: no bind is ever made unless you run --probe HOST --i-am-authorized.")
