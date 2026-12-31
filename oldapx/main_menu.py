from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_acl, module_client, module_compare, module_demo, module_export, module_hash, module_ldif, module_probe, module_rules, module_server, module_settings, module_system, module_tree
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Tree",          "discover & audit an offline root (--root)"),
    ("2",  C.GREEN,   "Server Config",       "slapd.conf / slapd.d / dse.ldif / ApacheDS"),
    ("3",  C.GREEN,   "LDIF Hashes",         "exposed userPassword / NT / weak schemes"),
    ("4",  C.CYAN,    "Client Config",       "ldap.conf / nslcd / pam_ldap / sssd"),
    ("5",  C.CYAN,    "Local System Scan",   "read-only scan of this host"),
    ("6",  C.CYAN,    "ACL Inspector",       "explain & assess an olcAccess rule"),
    ("7",  C.CYAN,    "Hash Classifier",     "classify password / rootpw values"),
    ("8",  C.MAGENTA, "Rule Catalog",        "all rules with CWE / ATT&CK mapping"),
    ("9",  C.MAGENTA, "Live Probe",          "consented anon-bind + RootDSE check"),
    ("10", C.MAGENTA, "Self-Test",           "weak vs hardened demo verification"),
    ("11", C.BLUE,    "Export Last Report",  "HTML / TXT / MD / JSON / CSV / SARIF"),
    ("12", C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity filter, masking, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_tree,
    "2":  module_server,
    "3":  module_ldif,
    "4":  module_client,
    "5":  module_system,
    "6":  module_acl,
    "7":  module_hash,
    "8":  module_rules,
    "9":  module_probe,
    "10": module_demo,
    "11": module_export,
    "12": module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color(('['+key+']').ljust(6), clr)}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
