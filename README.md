<h1 align="center">🦉 OLdapX</h1>

<p align="center"><b>Offline LDAP / Directory-Service Configuration Auditor</b><br/>
OpenLDAP · 389-ds / FreeIPA · ApacheDS · ldap.conf / nslcd / pam_ldap / sssd · LDIF hashes</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLdapX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only directory servers and hosts you own or are explicitly permitted to assess. The optional `--probe` check needs `--i-am-authorized` and a target you have consent to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLdapX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OLdapX reads LDAP and directory-service configuration straight off disk and
assesses it against a catalogue of hardening rules. It parses OpenLDAP
`slapd.conf` and the `slapd.d`/`cn=config` tree, 389-ds / FreeIPA `dse.ldif`,
ApacheDS LDIF, and the client stack (`ldap.conf`, `nslcd.conf`, `pam_ldap.conf`,
`sssd.conf`) — following include chains — plus LDIF exports. Each finding maps
to a CWE and a MITRE ATT&CK technique, is scored and rolled up into an A–F
grade, and can be exported as HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0. It is
strictly offline unless you explicitly request a consented live probe.

---

## 💭 Why I built this

Directory misconfiguration is quiet and expensive: an anonymous bind that
enumerates every user, a `rootpw` left in cleartext, an `olcAccess` rule ending
in `by * write`, a cleartext `syncrepl` replicating credentials across the wire,
or an LDIF export full of `{MD5}` hashes. I wanted one read-only pass that
understands all the major server and client formats, explains *why* each setting
is dangerous, and produces a CI-gradeable report — without ever touching the
live directory unless I say so.

---

## ✨ Features

- **OpenLDAP** — `slapd.conf` + `slapd.d`/`cn=config`: anon-bind, `require`,
  authz-regexp/policy, TLS cert/cipher/protocol, `rootpw`, `password-hash`,
  `olcAccess`, limits, syncrepl, logging, SASL secprops
- **389-ds / FreeIPA** — `dse.ldif`: `nsslapd-*` security, minssf, ACIs,
  password storage schemes, replication agreements
- **ApacheDS** — anonymous access, transports, TLS
- **Client stack** — `ldap.conf` / `nslcd` / `pam_ldap` / `sssd`: StartTLS,
  `TLS_REQCERT`, cleartext bind credentials, admin binddn, SASL secprops
- **LDIF data** — exposed `userPassword`, weak/salted hash schemes, Samba
  NT/LM and Kerberos key material, reused hashes
- **Scoring** — CWE + MITRE ATT&CK mapping, severity, A–F grade, remediation
- **Discovery** — audit an extracted filesystem root, individual files, or a
  read-only scan of the local host
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **Exports** — self-contained **HTML**, TXT / Markdown / JSON / CSV / **SARIF 2.1.0**, `--fail-on` CI gate
- **Optional live probe** — consented anonymous-bind + RootDSE check (hand-rolled
  BER/LDAP, short timeout), gated behind `--i-am-authorized`
- **Self-test** (`--demo`) — weak vs hardened fixtures verify detection
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLdapX` from the
[v2.0.0 release](https://github.com/owlsecx/OLdapX/releases/tag/v2.0.0):

```bash
chmod +x OLdapX
./OLdapX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLdapX.git
cd OLdapX
python3 -m oldapx --help        # run in place
pip install .                  # or install the `OLdapX` command
```

---

## 🚀 Usage

```bash
OLdapX                                         # interactive menu
OLdapX --root ./rootfs                         # audit an extracted filesystem
OLdapX --slapd /etc/openldap/slapd.conf        # audit slapd.conf
OLdapX --slapd /etc/openldap/slapd.d           # audit the cn=config tree
OLdapX --slapd /etc/dirsrv/slapd-x/dse.ldif    # audit 389-ds / FreeIPA
OLdapX --ldif export.ldif --min-severity high  # exposed password hashes
OLdapX --ldap-conf /etc/nslcd.conf             # client configuration
OLdapX --scan --sarif out.sarif --fail-on high # CI gate on the local host
OLdapX --probe ldap.lab --i-am-authorized      # consented live anon-bind check
OLdapX --root ./rootfs -o report.html          # the file name decides the format
OLdapX --root ./rootfs --accept accepted.json  # known exceptions, see below
OLdapX --root ./rootfs --baseline old.json     # new and resolved findings
OLdapX --compare old.json new.json -o diff.html
OLdapX --list-rules | --demo | --version
```

`--help` lists every option.

### Accepted findings

```json
[
  {"rule": "LDX-043", "where": "*/slapd.conf", "reason": "clients keep pools open", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line` and the context of a finding and may use
`*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

---

## 🗂️ Project layout

A Python package (`oldapx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OLdapX.desktop
oldapx/
oldapx/__init__.py
oldapx/__main__.py
oldapx/accept.py
oldapx/acl_engine.py
oldapx/analyze_389.py
oldapx/analyze_apacheds.py
oldapx/analyze_client.py
oldapx/analyze_ldif_data.py
oldapx/analyze_openldap.py
oldapx/audit_engine.py
oldapx/banner.py
oldapx/cli_non_interactive_mode.py
oldapx/client_parser.py
oldapx/colour_design_system.py
oldapx/compare.py
oldapx/config.py
oldapx/discovery.py
oldapx/ds_models.py
oldapx/entry_point.py
oldapx/file_helpers.py
oldapx/finding_model.py
oldapx/htmlkit.py
oldapx/identity_constants.py
oldapx/interactive_modules.py
oldapx/interrupt.py
oldapx/ldap_probe.py
oldapx/ldif_parser.py
oldapx/main_menu.py
oldapx/password_schemes.py
oldapx/render_terminal.py
oldapx/report_exporters.py
oldapx/rule_catalog.py
oldapx/rule_listing.py
oldapx/self_test.py
oldapx/server_model.py
oldapx/spinner.py
oldapx/tls_helpers.py
oldapx/tokenizer.py
oldapx/ui_primitives.py
```

---

## 🔍 Transparency

OLdapX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OLdapX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
