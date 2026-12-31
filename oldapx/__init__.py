# OLdapX — Offline LDAP / Directory Service Configuration Auditor
# Reads LDAP / directory-service configuration off disk — OpenLDAP
# slapd.conf and slapd.d/cn=config, 389-ds / FreeIPA dse.ldif,
# ApacheDS, and the client stack (ldap.conf, nslcd, pam_ldap, sssd) —
# plus LDIF exports. Flags anonymous-bind, TLS/StartTLS, cipher and
# protocol, rootpw / password-hash, olcAccess & 389 ACI, resource
# limits, syncrepl and exposed LDIF hashes, mapping each finding to
# CWE and MITRE ATT&CK with a score, an A–F grade and TXT / MD / JSON
# / CSV / SARIF export. Strictly offline unless an explicit, consented
# --probe is requested. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
