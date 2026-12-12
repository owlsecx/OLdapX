from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __edition__, __version__, __website__
from .audit_engine import _target, build_report, filter_report, run_audit
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_RANK, sev_rank
from .interactive_modules import render_probe
from .ldap_probe import probe
from .render_terminal import render_report
from .report_exporters import EXPORTERS, report_to_txt
from .rule_catalog import RULES
from .rule_listing import render_rules, rules_text
from .self_test import run_demo

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OLdapX --root ./rootfs                         audit an extracted filesystem
  OLdapX --slapd /etc/openldap/slapd.conf        audit slapd.conf
  OLdapX --slapd /etc/openldap/slapd.d           audit cn=config tree
  OLdapX --slapd /etc/dirsrv/slapd-x/dse.ldif    audit 389-ds / FreeIPA
  OLdapX --ldif export.ldif --min-severity high  exposed password hashes
  OLdapX --ldap-conf /etc/nslcd.conf             client configuration
  OLdapX --scan --sarif out.sarif --fail-on high CI gate on the local host
  OLdapX --probe ldap.lab --i-am-authorized      consented live anon-bind check
  OLdapX --list-rules | --demo | --version

exit codes: 0 ok, 1 error, 2 --fail-on threshold met, 3 --demo detection missed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OLdapX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OLdapX — offline LDAP / directory service configuration & anonymous-bind auditor")
    parser.add_argument("paths", nargs="*", help="extra files/directories (auto-detected)")
    parser.add_argument("--root", metavar="DIR", help="audit an offline filesystem root / config tree")
    parser.add_argument("--slapd", metavar="FILE", action="append",
                        help="slapd.conf, slapd.d dir, cn=config / dse.ldif / ApacheDS LDIF (repeatable)")
    parser.add_argument("--ldif", metavar="FILE", action="append", help="LDIF export to scan (repeatable)")
    parser.add_argument("--ldap-conf", metavar="FILE", action="append",
                        help="client ldap.conf / nslcd.conf / pam_ldap.conf / sssd.conf (repeatable)")
    parser.add_argument("--scan", action="store_true", help="read-only scan of the local system (/)")
    parser.add_argument("--min-severity", metavar="SEV", choices=SEVERITIES,
                        help="hide findings below SEV (" + "|".join(SEVERITIES) + ")")
    parser.add_argument("--fail-on", metavar="SEV", choices=SEVERITIES + ["none"],
                        help="exit 2 if any finding >= SEV")
    parser.add_argument("--format", choices=list(EXPORTERS), help="stdout / -o format (default: terminal)")
    parser.add_argument("-o", "--output", help="write report (--format) to file")
    parser.add_argument("--txt", metavar="FILE", help="export TXT report")
    parser.add_argument("--md", metavar="FILE", help="export Markdown report")
    parser.add_argument("--json", metavar="FILE", help="export JSON report")
    parser.add_argument("--csv", metavar="FILE", help="export CSV report")
    parser.add_argument("--sarif", metavar="FILE", help="export SARIF 2.1.0 report")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalog")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("--probe", metavar="HOST", help="LIVE anonymous-bind/RootDSE probe (needs consent flag)")
    parser.add_argument("--probe-port", type=int, metavar="PORT", help="probe port (default 389)")
    parser.add_argument("--probe-timeout", type=float, metavar="SEC", help="probe socket timeout (default 3s)")
    parser.add_argument("--i-am-authorized", action="store_true",
                        help="explicit consent that you are authorized to probe --probe HOST")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in evidence")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact terminal output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OLdapX {__version__} — {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.show_secrets:
        CONFIG["mask_secrets"] = False
    if args.list_rules:
        if args.format == "json":
            return _emit(json.dumps(RULES, indent=2), args.output)
        if no_color() or args.output:
            return _emit(rules_text(), args.output)
        render_rules()
        return 0
    if args.demo:
        return run_demo(verbose=not args.quiet)

    findings_extra: List[Dict[str, Any]] = []
    probe_target: List[Dict[str, Any]] = []
    if args.probe:
        if not args.i_am_authorized:
            print("[ERROR] --probe connects to a live directory; add --i-am-authorized to confirm "
                  "you are authorized to test " + args.probe, file=sys.stderr)
            return 1
        port = args.probe_port or int(CONFIG.get("probe_port", 389))
        to = args.probe_timeout or float(CONFIG.get("probe_timeout", 3.0))
        if not 0.5 <= to <= 30:
            parser.error("--probe-timeout must be between 0.5 and 30")
        res = probe(args.probe, port, to)
        if res["error"] and not res["connected"]:
            print("[ERROR] probe: " + res["error"], file=sys.stderr)
            return 1
        if not (args.format or args.output or args.json or args.sarif):
            render_probe(res)
        findings_extra.extend(res["findings"])
        probe_target.append(_target("probe", args.probe + ":" + str(port), []))

    if not (args.root or args.slapd or args.ldif or args.ldap_conf or args.scan or args.paths or args.probe):
        parser.print_help()
        return 0
    root = "/" if args.scan and not args.root else args.root
    rep = run_audit(root=root, slapd=args.slapd, ldif=args.ldif, ldap_conf=args.ldap_conf,
                    extra=args.paths)
    if findings_extra:
        rep = build_report(rep["findings"] + findings_extra, rep["targets"] + probe_target,
                           rep["errors"], rep["source"] + ("; probe=" + args.probe if args.probe else ""),
                           rep["elapsed"])
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    view = filter_report(rep, min_sev)
    rc = 0
    for opt, fmt in (("txt", "txt"), ("md", "md"), ("json", "json"), ("csv", "csv"), ("sarif", "sarif")):
        dest = getattr(args, opt)
        if dest:
            rc = max(rc, _emit(EXPORTERS[fmt][0](view), dest))
    if args.format:
        rc = max(rc, _emit(EXPORTERS[args.format][0](view), args.output))
    elif args.output:
        rc = max(rc, _emit(report_to_txt(view), args.output))
    elif not (args.txt or args.md or args.json or args.csv or args.sarif):
        render_report(view, verbose=not args.quiet)
    else:
        print("[*] " + str(len(view["findings"])) + " finding(s); score " + str(view["score"])
              + " grade " + view["grade"], file=sys.stderr)
    fail_on = (args.fail_on or CONFIG.get("fail_on", "none")).lower()
    if fail_on != "none" and fail_on in _SEV_RANK:
        hits = [f for f in rep["findings"] if sev_rank(f["severity"]) >= sev_rank(fail_on)]
        if hits:
            print("[FAIL] " + str(len(hits)) + " finding(s) at or above '" + fail_on + "'", file=sys.stderr)
            rc = 2
    return rc
