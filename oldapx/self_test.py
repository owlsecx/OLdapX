from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

from .acl_engine import parse_acl
from .audit_engine import run_audit
from .client_parser import parse_client_conf
from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import sev_rank
from .ldif_parser import parse_ldif
from .password_schemes import classify_password
from .render_terminal import _loc, render_findings
from .rule_catalog import RULES
from .server_model import parse_slapd_conf
from .tls_helpers import weak_cipher_tokens
from .ui_primitives import err, info, ok, print_header, progress_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# SELF-TEST (--demo)
# ═══════════════════════════════════════════════════════════════


_DEMO_WEAK_SLAPD = """# deliberately weak OpenLDAP configuration (OLdapX demo)
include         /etc/openldap/schema/core.schema
include         /etc/openldap/schema/cosine.schema
pidfile         /var/run/openldap/slapd.pid
allow           bind_anon_cred bind_v2
loglevel        0
TLSCipherSuite  ALL:NULL:RC4-MD5:EXPORT
TLSProtocolMin  3.1
TLSVerifyClient never
sasl-secprops   none
authz-policy    any
authz-regexp    (.*) uid=$1,dc=example,dc=org
sizelimit       unlimited
limits anonymous size=unlimited time=unlimited
referral        ldap://ldap-old.example.org

database        mdb
suffix          "dc=example,dc=org"
rootdn          "cn=Manager,dc=example,dc=org"
rootpw          SuperSecret123
password-hash   {MD5}
directory       /var/lib/ldap
access to attrs=userPassword,shadowLastChange
        by self write
        by * read
access to *
        by users write
        by * write
syncrepl rid=001
        provider=ldap://provider.example.org:389
        bindmethod=simple
        binddn="cn=replicator,dc=example,dc=org"
        credentials=ReplPass!
        searchbase="dc=example,dc=org"
        tls_reqcert=never
        type=refreshAndPersist

database        monitor
"""

_DEMO_WEAK_CNCONFIG = {
    "cn=config.ldif": """# AUTO-GENERATED FILE - DO NOT EDIT!! Use ldapmodify.
dn: cn=config
objectClass: olcGlobal
cn: config
olcAllows: bind_anon_dn
olcTLSCipherSuite: DEFAULT:+3DES:+RC4
olcLogLevel: none
olcIdleTimeout: 0
""",
    "cn=config/olcDatabase={0}config.ldif": """dn: olcDatabase={0}config
objectClass: olcDatabaseConfig
olcDatabase: {0}config
olcRootPW: configpass
olcAccess: {0}to * by * read
""",
    "cn=config/olcDatabase={1}mdb.ldif": """dn: olcDatabase={1}mdb
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: {1}mdb
olcSuffix: dc=corp,dc=lan
olcRootDN: cn=admin,dc=corp,dc=lan
olcRootPW: {SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=
olcAccess: {0}to attrs=userPassword by users write by anonymous auth by * none
olcAccess: {1}to * by * read
olcLimits: {0}* size=unlimited time.soft=unlimited
olcSyncrepl: {0}rid=002 provider=ldap://10.0.0.5 bindmethod=simple
  binddn="cn=repl,dc=corp,dc=lan" credentials=r3pl tls_reqcert=allow
  searchbase="dc=corp,dc=lan"
""",
}

_DEMO_WEAK_DSE = """dn: cn=config
objectClass: top
objectClass: nsslapdConfig
cn: config
nsslapd-allow-anonymous-access: on
nsslapd-allow-unauthenticated-binds: on
nsslapd-security: off
nsslapd-require-secure-binds: off
nsslapd-rootpw: DirMgrPass1
nsslapd-rootpwstoragescheme: CLEAR
passwordStorageScheme: SHA
nsslapd-sizelimit: -1
nsslapd-timelimit: -1
aci: (targetattr="*")(version 3.0; acl "open"; allow (all) userdn="ldap:///anyone";)

dn: cn=encryption,cn=config
objectClass: nsEncryptionConfig
cn: encryption
sslVersionMin: TLS1.0
nsSSL3Ciphers: +all,+rsa_rc4_128_md5

dn: cn=to-replica2,cn=replica,cn=dc\\3Dexample\\2Cdc\\3Dorg,cn=mapping tree,cn=config
objectClass: nsds5replicationagreement
nsDS5ReplicaHost: replica2.example.org
nsDS5ReplicaPort: 389
nsDS5ReplicaTransportInfo: LDAP
nsDS5ReplicaBindMethod: SIMPLE
nsDS5ReplicaCredentials: replsecret

dn: cn=config,cn=ldbm database,cn=plugins,cn=config
nsslapd-lookthroughlimit: -1
"""

_DEMO_WEAK_LDIF = """version: 1
# user export
dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: alice
userPassword: Winter2026!

dn: uid=bob,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: bob
userPassword: {CRYPT}aBcD3fGhIjKlM
sambaNTPassword: 8846F7EAEE8FB117AD06BDD830B7586C
sambaLMPassword: E52CAC67419A9A224A3B108F3FA6CB6D

dn: uid=carol,ou=people,dc=example,dc=org
userPassword:: e01ENX1YMDNNTzFxblpkWWRneWZldUlMUG1RPT0=

dn: uid=dave,ou=people,dc=example,dc=org
userPassword: {SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=

dn: uid=erin,ou=people,dc=example,dc=org
userPassword: {SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=
this line is garbage without colon
: also garbage

dn: uid=frank,ou=people,dc=example,dc=org
userPassword: {SSHA}abcdefghijklmnopqrstuvwxyz012345
"""

_DEMO_WEAK_CLIENT = """# /etc/openldap/ldap.conf
BASE    dc=example,dc=org
URI     ldap://ldap.example.org ldap://ldap2.example.org
TLS_REQCERT never
SASL_SECPROPS none
"""

_DEMO_WEAK_NSLCD = """uid nslcd
gid ldap
uri ldap://ldap.example.org/
base dc=example,dc=org
binddn cn=admin,dc=example,dc=org
bindpw AdminPass!
ssl off
tls_reqcert allow
"""

_DEMO_WEAK_SSSD = """[domain/corp]
id_provider = ldap
ldap_uri = ldap://dc1.corp.lan
ldap_default_bind_dn = cn=proxy,dc=corp,dc=lan
ldap_default_authtok = Pr0xyPass
ldap_tls_reqcert = never
ldap_auth_disable_tls_never_use_in_production = true
"""

_DEMO_WEAK_DEFAULT = """SLAPD_SERVICES="ldap:/// ldapi:///"
"""

_DEMO_HARD_SLAPD = """# hardened OpenLDAP configuration (OLdapX demo)
moduleload      ppolicy.la
disallow        bind_anon
require         authc
security        tls=128 simple_bind=128
loglevel        stats
sizelimit       500
timelimit       60
idletimeout     300
password-hash   {ARGON2}
sasl-secprops   noanonymous,noplain,minssf=128
TLSCertificateFile    /etc/openldap/certs/server.crt
TLSCertificateKeyFile /etc/openldap/certs/server.key
TLSCACertificateFile  /etc/openldap/certs/ca.crt
TLSCipherSuite  HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES
TLSProtocolMin  3.3

database        mdb
suffix          "dc=example,dc=org"
rootdn          "cn=Manager,dc=example,dc=org"
rootpw          {ARGON2}$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$Zm9vYmFyYmF6
directory       /var/lib/ldap
overlay         ppolicy
ppolicy_default "cn=default,ou=policies,dc=example,dc=org"
ppolicy_hash_cleartext on
access to attrs=userPassword,shadowLastChange
        by self write
        by anonymous auth
        by * none
access to *
        by self read
        by users read
        by * none
syncrepl rid=001 provider=ldaps://provider.example.org bindmethod=sasl
        saslmech=external tls_reqcert=demand tls_cacert=/etc/openldap/certs/ca.crt
        searchbase="dc=example,dc=org" type=refreshAndPersist

database        monitor
access to * by dn.exact="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" read by * none
"""

_DEMO_HARD_CLIENT = """URI         ldaps://ldap.example.org
BASE        dc=example,dc=org
TLS_REQCERT demand
TLS_CACERT  /etc/openldap/certs/ca.crt
SASL_SECPROPS noanonymous,noplain,minssf=128
"""

_DEMO_EXPECT_WEAK = [
    "LDX-001", "LDX-002", "LDX-003", "LDX-004", "LDX-005", "LDX-006", "LDX-010", "LDX-011",
    "LDX-012", "LDX-013", "LDX-014", "LDX-020", "LDX-021", "LDX-022", "LDX-023", "LDX-024", "LDX-025",
    "LDX-030", "LDX-031", "LDX-032", "LDX-034", "LDX-036", "LDX-037", "LDX-040", "LDX-041",
    "LDX-042", "LDX-043", "LDX-044", "LDX-050", "LDX-051", "LDX-052", "LDX-053", "LDX-060",
    "LDX-061", "LDX-063", "LDX-070", "LDX-071", "LDX-072", "LDX-074", "LDX-075", "LDX-080",
    "LDX-081", "LDX-082", "LDX-083", "LDX-084", "LDX-085",
]

def _write_tree(base: Path, files: Dict[str, str]) -> None:
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

def run_demo(verbose: bool = False) -> int:
    """Build weak + hardened trees, audit both, verify detections. Returns exit code."""
    tmp = Path(tempfile.mkdtemp(prefix="oldapx-demo-"))
    rc = 0
    try:
        weak = tmp / "weak"
        hard = tmp / "hardened"
        files = {
            "etc/openldap/slapd.conf": _DEMO_WEAK_SLAPD,
            "etc/openldap/ldap.conf": _DEMO_WEAK_CLIENT,
            "etc/nslcd.conf": _DEMO_WEAK_NSLCD,
            "etc/sssd/sssd.conf": _DEMO_WEAK_SSSD,
            "etc/default/slapd": _DEMO_WEAK_DEFAULT,
            "etc/dirsrv/slapd-example/dse.ldif": _DEMO_WEAK_DSE,
            "srv/backup/export.ldif": _DEMO_WEAK_LDIF,
        }
        for rel, content in _DEMO_WEAK_CNCONFIG.items():
            files["etc/ldap/slapd.d/" + rel] = content
        _write_tree(weak, files)
        _write_tree(hard, {"etc/openldap/slapd.conf": _DEMO_HARD_SLAPD,
                           "etc/openldap/ldap.conf": _DEMO_HARD_CLIENT})
        os.chmod(hard / "etc/openldap/slapd.conf", 0o600)
        os.chmod(weak / "etc/openldap/slapd.conf", 0o644)
        print_header("OLdapX self-test (--demo)")
        info("temp tree: " + str(tmp))
        steps = [("weak tree", weak), ("hardened tree", hard)]
        reports: Dict[str, Dict[str, Any]] = {}
        for i, (name, path) in enumerate(steps, 1):
            print(progress_bar(i - 1, len(steps), label="auditing " + name))
            reports[name] = run_audit(root=str(path))
        print(progress_bar(len(steps), len(steps), label="done"))
        wr = reports["weak tree"]
        hr = reports["hardened tree"]
        got = {f["rule"] for f in wr["findings"]}
        missed = [r for r in _DEMO_EXPECT_WEAK if r not in got]
        section("Weak configuration")
        info("targets: " + str(len(wr["targets"])) + "   findings: " + str(len(wr["findings"]))
             + "   score " + str(wr["score"]) + " grade " + wr["grade"])
        rows = []
        for rid in _DEMO_EXPECT_WEAK:
            hit = rid in got
            rows.append([rid, color("detected", C.GREEN) if hit else color("MISSED", C.RED + C.BOLD),
                         RULES[rid]["title"]])
        table(["Rule", "Result", "Title"], rows, max_col=64)
        section("Hardened configuration")
        bad = [f for f in hr["findings"] if sev_rank(f["severity"]) >= sev_rank("medium")]
        info("targets: " + str(len(hr["targets"])) + "   findings: " + str(len(hr["findings"]))
             + "   score " + str(hr["score"]) + " grade " + hr["grade"])
        for f in bad:
            warn("unexpected " + f["severity"] + " " + f["rule"] + " " + f["title"] + " @ " + _loc(f))
        if verbose:
            render_findings(hr, verbose=False)
        # parser robustness on garbage
        junk_ok = True
        try:
            parse_ldif("\x00\x01garbage\n::::\n dn\n-\n" * 50, "junk")
            parse_slapd_conf("access to \"unterminated\nby\n\tby * \n database\n", "junk")
            parse_acl("to by by by")
            parse_client_conf("[x\n=\n==\nkey", "junk-sssd.conf")
            weak_cipher_tokens(":::")
            classify_password("{")
        except Exception as e:      # noqa: BLE001
            junk_ok = False
            err("parser crashed on malformed input: " + str(e))
        print()
        if missed:
            err("missed detections: " + ", ".join(missed))
            rc = 3
        if bad:
            err(str(len(bad)) + " medium+ finding(s) on the hardened set")
            rc = 3
        if not junk_ok:
            rc = 3
        if rc == 0:
            ok("self-test passed: " + str(len(_DEMO_EXPECT_WEAK)) + " expected detections confirmed, "
               "hardened set clean, malformed input tolerated")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not tmp.exists():
            info("temp tree removed")
    return rc

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
