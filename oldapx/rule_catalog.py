from __future__ import annotations

from typing import Any, Dict, Optional

# ═══════════════════════════════════════════════════════════════
# RULE CATALOG
# ═══════════════════════════════════════════════════════════════


CATEGORIES: Dict[str, str] = {
    "bind":        "Bind / Authentication",
    "transport":   "Transport Security (TLS)",
    "credentials": "Credential Storage",
    "acl":         "Access Control (ACL / ACI)",
    "limits":      "Resource Limits",
    "replication": "Replication",
    "client":      "Client Configuration",
    "data":        "LDIF Data Exposure",
    "hardening":   "General Hardening",
    "probe":       "Live Probe",
}

def _r(title: str, severity: str, category: str, cwe: str, mitre: str,
       desc: str, fix: str) -> Dict[str, str]:
    return {"title": title, "severity": severity, "category": category,
            "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = {
    # ── bind ──────────────────────────────────────────────────
    "LDX-001": _r("Anonymous bind is permitted", "high", "bind", "CWE-287", "T1087.002",
        "The server does not disallow anonymous (empty DN, empty password) binds. Unauthenticated clients can "
        "enumerate users, groups and naming contexts.",
        "OpenLDAP: add 'disallow bind_anon' (olcDisallows: bind_anon) and 'require authc' (olcRequires: authc) on"
        " the frontend. 389-ds/FreeIPA: set nsslapd-allow-anonymous-access: rootdse (or off). ApacheDS: ads-"
        "allowAnonymousAccess: FALSE."),
    "LDX-002": _r("Unauthenticated / anonymous-credential binds allowed", "high", "bind", "CWE-287", "T1078",
        "bind_anon_cred / bind_anon_dn (or 389 nsslapd-allow-unauthenticated-binds) lets a client bind with a DN "
        "but no password, which many applications mistake for success.",
        "Remove bind_anon_cred and bind_anon_dn from olcAllows/allow. On 389-ds set nsslapd-allow-"
        "unauthenticated-binds: off."),
    "LDX-003": _r("Legacy LDAPv2 binds allowed", "low", "bind", "CWE-477", "T1078",
        "LDAPv2 is obsolete (RFC 3494) and lacks StartTLS and modern SASL semantics.",
        "Remove 'allow bind_v2' / olcAllows: bind_v2."),
    "LDX-004": _r("Authentication not required for operations", "medium", "bind", "CWE-306", "T1087.002",
        "No 'require authc' is configured, so search/compare operations can run on an anonymous session even "
        "where anonymous bind is restricted by ACL.",
        "Add 'require authc' globally or per database (olcRequires: authc)."),
    "LDX-005": _r("Overly broad SASL authz-regexp mapping", "medium", "bind", "CWE-863", "T1078",
        "An authz-regexp/olcAuthzRegexp that matches '.*' maps arbitrary SASL identities to directory DNs and may"
        " allow identity confusion or privilege escalation.",
        "Anchor authz-regexp patterns to specific realms/mechanisms, e.g. "
        "'uid=([^,]*),cn=example.org,cn=gssapi,cn=auth'."),
    "LDX-006": _r("Permissive proxy authorization policy", "low", "bind", "CWE-863", "T1134",
        "authz-policy any/all allows proxied authorization (RFC 4370) based on any authzTo/authzFrom attribute; "
        "users who can write those attributes can impersonate others.",
        "Use 'authz-policy to' (or none) and restrict write access to authzTo/authzFrom."),
    # ── transport ─────────────────────────────────────────────
    "LDX-010": _r("No TLS certificate configured — directory serves cleartext only", "high", "transport", "CWE-319", "T1040",
        "No TLSCertificateFile / olcTLSCertificateFile (or nsslapd-security is off). Binds, including passwords, "
        "travel in cleartext over ldap://.",
        "Configure olcTLSCertificateFile, olcTLSCertificateKeyFile and olcTLSCACertificateFile and enable "
        "ldaps:/// or StartTLS. 389-ds: nsslapd-security: on."),
    "LDX-011": _r("Transport security (SSF) not enforced", "medium", "transport", "CWE-319", "T1040",
        "olcSecurity/security does not require tls or ssf>=128 (389: nsslapd-require-secure-binds off / nsslapd-"
        "minssf 0). Clients may bind over cleartext even when TLS exists.",
        "Set 'security tls=128 simple_bind=128' (olcSecurity: tls=128). On 389-ds set nsslapd-require-secure-"
        "binds: on and nsslapd-minssf: 128."),
    "LDX-012": _r("Cleartext ldap:// listener exposed on all interfaces", "medium", "transport", "CWE-319", "T1040",
        "SLAPD_SERVICES / -h or an ApacheDS transport listens with ldap:// on a non-loopback address without "
        "enforcing StartTLS.",
        "Listen only on ldaps:/// and ldapi:///, or keep ldap:// on loopback and enforce StartTLS via "
        "olcSecurity."),
    "LDX-013": _r("Weak TLS cipher suite", "high", "transport", "CWE-327", "T1557",
        "TLSCipherSuite enables NULL, EXPORT, RC4, DES/3DES, MD5, anonymous (aNULL) or LOW ciphers, enabling "
        "downgrade and decryption attacks.",
        "Use e.g. olcTLSCipherSuite: HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES (OpenSSL) or SECURE256:-VERS-ALL:+VERS-"
        "TLS1.2:+VERS-TLS1.3 (GnuTLS)."),
    "LDX-014": _r("Obsolete TLS protocol version allowed", "medium", "transport", "CWE-326", "T1557",
        "TLSProtocolMin (or 389 sslVersionMin) allows SSLv3, TLS 1.0 or TLS 1.1.",
        "Set olcTLSProtocolMin: 3.3 (TLS 1.2) and sslVersionMin: TLS1.2 on 389-ds."),
    "LDX-015": _r("Server private key file is group/world readable", "medium", "transport", "CWE-732", "T1552.004",
        "The TLS private key referenced by the configuration is readable by other users.",
        "chmod 0600 (or 0640 root:ldap) the key file and keep it outside world-readable paths."),
    "LDX-016": _r("TLS configured without CA certificate", "low", "transport", "CWE-295", "T1557",
        "A certificate is configured but no TLSCACertificateFile/Path, so client-certificate and replication peer"
        " verification is impossible.",
        "Set olcTLSCACertificateFile to the issuing CA bundle."),
    # ── credentials ───────────────────────────────────────────
    "LDX-020": _r("rootdn password stored in plaintext", "critical", "credentials", "CWE-256", "T1552.001",
        "rootpw/olcRootPW (or nsslapd-rootpw) is stored in cleartext. Anyone reading the configuration obtains "
        "full directory administrator rights.",
        "Generate a hash with 'slappasswd -h {SSHA}' (or {ARGON2}/{PBKDF2-SHA512} with the matching module) and "
        "store only the hash. Better: remove rootpw and use ldapi:/// + EXTERNAL."),
    "LDX-021": _r("rootdn password uses a weak hash scheme", "high", "credentials", "CWE-916", "T1110.002",
        "rootpw uses {MD5}, {SMD5}, {SHA}, {CRYPT} (DES/MD5-crypt) or another fast/unsalted scheme that is "
        "trivially cracked offline.",
        "Re-hash with {ARGON2} (pw-argon2 module), {PBKDF2-SHA512} or at minimum {SSHA}."),
    "LDX-022": _r("Default password hash scheme is weak", "high", "credentials", "CWE-916", "T1110.002",
        "password-hash/olcPasswordHash (389: passwordStorageScheme / nsslapd-rootpwstoragescheme) stores new user"
        " passwords with a weak or cleartext scheme.",
        "Set olcPasswordHash: {ARGON2} or {PBKDF2-SHA512}; on 389-ds use PBKDF2_SHA256 or PBKDF2-SHA512."),
    "LDX-023": _r("cn=config database has a password-based rootdn", "medium", "credentials", "CWE-250", "T1078.003",
        "olcDatabase={0}config defines olcRootPW, enabling remote password-based reconfiguration of the server "
        "(including ACLs and modules).",
        "Remove olcRootPW from {0}config and manage config only through ldapi:/// with SASL EXTERNAL as root."),
    "LDX-024": _r("Configuration file containing secrets is world-readable", "high", "credentials", "CWE-732", "T1552.001",
        "A file that holds rootpw, bindpw or replication credentials is readable by others.",
        "chmod 0600 (owner ldap/root) the configuration file or slapd.d tree."),
    "LDX-025": _r("Password policy overlay not configured", "low", "credentials", "CWE-307", "T1110.001",
        "No ppolicy overlay (or 389 passwordLockout) is active, so there is no lockout or password quality "
        "enforcement for directory accounts.",
        "Load the ppolicy module/overlay with a default policy enforcing pwdLockout, pwdMaxFailure and "
        "pwdMinLength (389: passwordLockout: on)."),
    "LDX-026": _r("ppolicy does not hash cleartext password changes", "medium", "credentials", "CWE-256", "T1003",
        "olcPPolicyHashCleartext is FALSE: plain-text userPassword values written by clients are stored without "
        "hashing.",
        "Set olcPPolicyHashCleartext: TRUE (ppolicy_hash_cleartext)."),
    # ── acl ───────────────────────────────────────────────────
    "LDX-030": _r("ACL grants write/manage to anonymous or everyone", "critical", "acl", "CWE-732", "T1098",
        "An access rule grants 'by * write|manage' or 'by anonymous write', letting unauthenticated clients "
        "modify directory content.",
        "Restrict write to 'by self write' and administrative groups; end rules with 'by * none'."),
    "LDX-031": _r("Sensitive password attributes readable by anonymous/everyone", "high", "acl", "CWE-200", "T1003",
        "An ACL grants read/search/compare on userPassword, shadow*, sambaNTPassword, krb* or similar attributes "
        "to '*' / anonymous / users, exposing hashes for offline cracking.",
        "Use: to attrs=userPassword,shadowLastChange by self write by anonymous auth by * none."),
    "LDX-032": _r("Authenticated users can write sensitive attributes of others", "critical", "acl", "CWE-284", "T1098",
        "'by users write' (or dn.regex=.*) on userPassword/shadow* lets any authenticated account reset other "
        "users' credentials.",
        "Replace 'by users write' with 'by self write' and a dedicated admin group."),
    "LDX-033": _r("Database has no access controls (implicit read by *)", "medium", "acl", "CWE-276", "T1087.002",
        "No access/olcAccess rules exist for the database or frontend; OpenLDAP's default policy is 'access to * "
        "by * read', exposing every entry and attribute.",
        "Define explicit olcAccess rules ending with 'by * none' on each database."),
    "LDX-034": _r("Catch-all ACL grants read on everything to everyone", "medium", "acl", "CWE-200", "T1087.002",
        "'access to * by * read' (or anonymous read) exposes the full directory to anyone able to connect.",
        "Grant read only to 'users' or specific groups, keep anonymous to 'auth'."),
    "LDX-035": _r("ACL control stop/continue or broad regex opens unintended access", "low", "acl", "CWE-863", "T1098",
        "dn.regex=\".*\" or 'by * +rwx'-style privilege strings broaden rules far beyond the intent.",
        "Use dn.subtree/dn.exact selectors and named access levels."),
    "LDX-036": _r("389-ds ACI grants anyone write or password access", "critical", "acl", "CWE-732", "T1098",
        "An aci with userdn=\"ldap:///anyone\" grants write/add/delete/all, or read on userPassword, to "
        "unauthenticated users.",
        "Restrict the ACI to userdn=\"ldap:///all\" or self (userdn=\"ldap:///self\") and exclude userPassword from "
        "targetattr."),
    "LDX-037": _r("Monitor / config backend readable by everyone", "medium", "acl", "CWE-200", "T1082",
        "cn=monitor or cn=config is readable by * / anonymous, disclosing connections, operations, bind DNs and "
        "configuration.",
        "Restrict cn=monitor and cn=config to the admin identity "
        "(gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth)."),
    # ── limits ────────────────────────────────────────────────
    "LDX-040": _r("No size limit / unlimited size limit", "low", "limits", "CWE-770", "T1499",
        "sizelimit is missing or 'unlimited' (389 nsslapd-sizelimit -1), so a single query can dump the whole "
        "directory and stress the server.",
        "Set olcSizeLimit: 500 (or similar) and raise it only for trusted service DNs via olcLimits."),
    "LDX-041": _r("No time limit / unlimited time limit", "low", "limits", "CWE-400", "T1499",
        "timelimit is missing or 'unlimited' (389 nsslapd-timelimit -1).",
        "Set olcTimeLimit: 60 (soft) and use olcLimits for exceptions."),
    "LDX-042": _r("olcLimits grants unlimited resources to anonymous/everyone", "medium", "limits", "CWE-770", "T1499.003",
        "A limits rule targets '*', anonymous or users with size=unlimited/time=unlimited, removing all resource "
        "protection.",
        "Scope unlimited limits to specific service DNs (dn.exact=...) only."),
    "LDX-043": _r("No idle connection timeout", "info", "limits", "CWE-400", "T1499",
        "idletimeout is unset or 0; idle connections are held forever, aiding connection exhaustion.",
        "Set olcIdleTimeout: 300 (389: nsslapd-idletimeout: 300)."),
    "LDX-044": _r("Unlimited lookthrough / ID-list scan limit", "low", "limits", "CWE-770", "T1499",
        "389-ds nsslapd-lookthroughlimit or nsslapd-idlistscanlimit is -1 (unlimited).",
        "Keep defaults (5000 / 4000) and raise per-user via nsLookThroughLimit."),
    # ── replication ───────────────────────────────────────────
    "LDX-050": _r("syncrepl / replication consumer connects without TLS", "high", "replication", "CWE-319", "T1040",
        "syncrepl provider=ldap:// without starttls=critical (or a 389 agreement with nsDS5ReplicaTransportInfo: "
        "LDAP) replicates the full DIT and its credentials in cleartext.",
        "Use provider=ldaps:// or starttls=critical, with tls_reqcert=demand; on 389-ds use "
        "nsDS5ReplicaTransportInfo: TLS or SSL."),
    "LDX-051": _r("Replication credentials stored in cleartext", "medium", "replication", "CWE-260", "T1552.001",
        "syncrepl credentials= or nsDS5ReplicaCredentials holds a cleartext password.",
        "Prefer SASL EXTERNAL with client certificates (bindmethod=sasl saslmech=external) and protect the "
        "configuration file permissions."),
    "LDX-052": _r("Replication TLS certificate verification disabled", "high", "replication", "CWE-295", "T1557",
        "syncrepl tls_reqcert=never/allow lets a man-in-the-middle impersonate the provider.",
        "Set tls_reqcert=demand and tls_cacert=/path/to/ca.pem."),
    "LDX-053": _r("Replication binds anonymously or with simple bind", "low", "replication", "CWE-287", "T1078",
        "syncrepl uses bindmethod=simple (password) — acceptable only over TLS — or no binddn.",
        "Prefer bindmethod=sasl saslmech=external with a client certificate."),
    # ── hardening ─────────────────────────────────────────────
    "LDX-060": _r("Logging disabled or minimal", "low", "hardening", "CWE-778", "T1562.002",
        "loglevel is 0/none (389: nsslapd-accesslog-logging-enabled off), so binds, failed authentications and "
        "modifications are not audited.",
        "Set olcLogLevel: stats (256) at minimum and ship logs to a SIEM."),
    "LDX-061": _r("SASL security properties allow plaintext mechanisms", "low", "hardening", "CWE-523", "T1040",
        "sasl-secprops/olcSaslSecProps is 'none' or minssf=0, permitting PLAIN/LOGIN over cleartext.",
        "Use olcSaslSecProps: noanonymous,noplain,minssf=128."),
    "LDX-062": _r("Server exposes software version in RootDSE / banner", "info", "hardening", "CWE-200", "T1592.002",
        "vendorVersion or a version string is published, aiding vulnerability targeting.",
        "Restrict RootDSE attributes or ACL vendorVersion where supported."),
    "LDX-063": _r("Referral / chaining to cleartext ldap:// target", "low", "hardening", "CWE-319", "T1040",
        "referral/olcReferral or chain-uri points to ldap:// without TLS.",
        "Use ldaps:// referrals and chain-uri with starttls=yes."),
    # ── client ────────────────────────────────────────────────
    "LDX-070": _r("Client uses ldap:// without StartTLS", "high", "client", "CWE-319", "T1040",
        "URI/uri/ldap_uri points to ldap:// and START_TLS/ssl start_tls/ldap_id_use_start_tls is not enabled, so "
        "PAM/NSS binds expose passwords on the wire.",
        "Use ldaps:// URIs, or set 'ssl start_tls' (nslcd/pam_ldap) / ldap_id_use_start_tls = True (sssd)."),
    "LDX-071": _r("Client TLS certificate checking disabled (TLS_REQCERT allow/never)", "high", "client", "CWE-295", "T1557",
        "TLS_REQCERT never/allow (tls_reqcert, ldap_tls_reqcert) accepts any certificate, allowing transparent "
        "man-in-the-middle of LDAP sessions.",
        "Set TLS_REQCERT demand (or hard) and point TLS_CACERT at the directory CA."),
    "LDX-072": _r("Cleartext bind credentials in client configuration", "high", "client", "CWE-260", "T1552.001",
        "bindpw / rootbindpw / ldap_default_authtok is stored in cleartext in a client file.",
        "Use SASL/GSSAPI or a keytab; if a password is unavoidable restrict the file to 0600 root and use a "
        "least-privilege proxy DN (sssd: ldap_default_authtok_type = obfuscated_password is NOT encryption)."),
    "LDX-073": _r("Client TLS enabled without a CA certificate", "low", "client", "CWE-295", "T1557",
        "TLS is used but TLS_CACERT/TLS_CACERTDIR (tls_cacertfile, ldap_tls_cacert) is unset; verification relies"
        " on implicit system defaults or fails open.",
        "Set TLS_CACERT /etc/ssl/certs/directory-ca.pem explicitly."),
    "LDX-074": _r("Client SASL security properties too weak", "low", "client", "CWE-523", "T1040",
        "SASL_SECPROPS none or minssf=0 lets the client negotiate unprotected SASL sessions.",
        "SASL_SECPROPS noanonymous,noplain,minssf=56 (or higher)."),
    "LDX-075": _r("Client binds as the directory administrator", "high", "client", "CWE-250", "T1078.003",
        "binddn / rootbinddn uses cn=admin, cn=Manager or cn=Directory Manager; compromise of any client host "
        "yields full directory control.",
        "Create a read-only proxy service account restricted by ACL."),
    # ── data ──────────────────────────────────────────────────
    "LDX-080": _r("Cleartext userPassword in LDIF", "critical", "data", "CWE-256", "T1003",
        "An LDIF entry carries a userPassword without a {SCHEME} prefix, i.e. a plaintext password.",
        "Re-set the password through ppolicy with hashing enabled and purge the LDIF export."),
    "LDX-081": _r("Weak password hash scheme in LDIF", "high", "data", "CWE-916", "T1110.002",
        "userPassword uses {CRYPT}, {MD5}, {SMD5}, {SHA} or {CLEARTEXT}; these are fast/unsalted and crack in "
        "minutes on GPUs (hashcat modes 500/1500/100/101/111).",
        "Migrate to {ARGON2} or {PBKDF2-SHA512}; force password change on next login."),
    "LDX-082": _r("Salted SHA-1 ({SSHA}) password hashes in LDIF", "medium", "data", "CWE-916", "T1110.002",
        "{SSHA} is a single-iteration salted SHA-1 — better than unsalted but still fast to crack.",
        "Migrate to {ARGON2} / {PBKDF2-SHA512}."),
    "LDX-083": _r("NT/LM hashes exposed in LDIF (Samba attributes)", "high", "data", "CWE-522", "T1003",
        "sambaNTPassword / sambaLMPassword are pass-the-hash equivalent credentials.",
        "Remove Samba hash attributes from exports and restrict them with ACLs (by * none)."),
    "LDX-084": _r("Password hashes present in LDIF export", "info", "data", "CWE-200", "T1003",
        "The LDIF contains password material; exports should be treated as secrets.",
        "Strip userPassword and *Password attributes from routine exports (ldapsearch ... '* -userPassword')."),
    "LDX-085": _r("Identical password hash shared by multiple accounts", "medium", "data", "CWE-521", "T1110.004",
        "The same hash value appears on several entries (unsalted scheme or reused password).",
        "Force unique password resets and use salted schemes."),
    "LDX-086": _r("Kerberos / secret key material in LDIF", "high", "data", "CWE-522", "T1558",
        "krbPrincipalKey, ipaNTHash or similar key attributes are present in the export.",
        "Never export key material; restrict with ACLs and rotate the exposed keys."),
    # ── probe ─────────────────────────────────────────────────
    "LDX-090": _r("Live: anonymous bind accepted by server", "high", "probe", "CWE-287", "T1087.002",
        "The target accepted an anonymous simple bind.",
        "See LDX-001."),
    "LDX-091": _r("Live: RootDSE readable anonymously", "info", "probe", "CWE-200", "T1087.002",
        "The RootDSE (naming contexts, SASL mechanisms, controls) is readable without authentication. This is "
        "normal but discloses the base DN.",
        "Acceptable; restrict further with ACLs if policy requires."),
    "LDX-092": _r("Live: anonymous subtree search returns entries", "high", "probe", "CWE-200", "T1087.002",
        "An anonymous one-level search under a naming context returned entries.",
        "Add 'require authc' and restrictive olcAccess rules."),
    "LDX-093": _r("Live: StartTLS not supported on cleartext port", "medium", "probe", "CWE-319", "T1040",
        "The StartTLS extended operation (1.3.6.1.4.1.1466.20037) is not advertised or failed.",
        "Configure TLS certificates (see LDX-010)."),
    "LDX-094": _r("Live: PLAIN/LOGIN SASL mechanisms offered over cleartext", "low", "probe", "CWE-523", "T1040",
        "supportedSASLMechanisms lists PLAIN or LOGIN on a non-TLS connection.",
        "olcSaslSecProps: noplain,noanonymous,minssf=128."),
}

def finding(rule: str, file: str = "", line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None, context: str = "") -> Dict[str, Any]:
    """Build a finding record from a rule id plus location/evidence."""
    r = RULES.get(rule, {})
    return {
        "rule":        rule,
        "title":       r.get("title", rule),
        "severity":    severity or r.get("severity", "info"),
        "category":    r.get("category", "hardening"),
        "cwe":         r.get("cwe", ""),
        "mitre":       r.get("mitre", ""),
        "file":        str(file),
        "line":        int(line or 0),
        "context":     context,
        "evidence":    evidence,
        "detail":      detail or r.get("description", ""),
        "remediation": r.get("remediation", ""),
    }
