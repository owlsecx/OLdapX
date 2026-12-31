from __future__ import annotations

import socket
import ssl
import time
from typing import Any, Dict, List, Tuple

from .rule_catalog import finding

# ═══════════════════════════════════════════════════════════════
# OPTIONAL LIVE PROBE (explicit consent, short timeout)
# ═══════════════════════════════════════════════════════════════


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def ber(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(content)) + content

def ber_int(v: int, tag: int = 0x02) -> bytes:
    if v == 0:
        return ber(tag, b"\x00")
    b = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True)
    return ber(tag, b)

def ber_str(s: str, tag: int = 0x04) -> bytes:
    return ber(tag, s.encode("utf-8"))

def ber_read(buf: bytes, i: int) -> Tuple[int, bytes, int]:
    """Read one TLV at offset i → (tag, value, next offset). Raises ValueError if incomplete."""
    if i + 2 > len(buf):
        raise ValueError("short")
    tag = buf[i]
    ln = buf[i + 1]
    j = i + 2
    if ln & 0x80:
        nb = ln & 0x7F
        if nb == 0 or nb > 4 or j + nb > len(buf):
            raise ValueError("bad length")
        ln = int.from_bytes(buf[j:j + nb], "big")
        j += nb
    if j + ln > len(buf):
        raise ValueError("short")
    return tag, buf[j:j + ln], j + ln

def ber_children(content: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    i = 0
    while i < len(content):
        try:
            t, v, i = ber_read(content, i)
        except ValueError:
            break
        out.append((t, v))
    return out

def ldap_bind_anon(msgid: int) -> bytes:
    op = ber(0x60, ber_int(3) + ber_str("") + ber(0x80, b""))
    return ber(0x30, ber_int(msgid) + op)

def ldap_search(msgid: int, base: str, scope: int, attrs: List[str], size: int = 0) -> bytes:
    flt = ber(0x87, b"objectClass")
    al = ber(0x30, b"".join(ber_str(a) for a in attrs))
    op = ber(0x63, ber_str(base) + ber_int(scope, 0x0A) + ber_int(0, 0x0A) + ber_int(size)
             + ber_int(5) + ber(0x01, b"\x00") + flt + al)
    return ber(0x30, ber_int(msgid) + op)

def ldap_unbind(msgid: int) -> bytes:
    return ber(0x30, ber_int(msgid) + ber(0x42, b""))

def _recv_messages(sock: socket.socket, want_done_tag: int, deadline: float) -> List[Tuple[int, bytes]]:
    """Collect (protocolOp tag, content) until a message with want_done_tag arrives."""
    buf = b""
    msgs: List[Tuple[int, bytes]] = []
    while time.time() < deadline:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        while True:
            try:
                _t, v, nxt = ber_read(buf, 0)
            except ValueError:
                break
            buf = buf[nxt:]
            kids = ber_children(v)
            if len(kids) >= 2:
                msgs.append((kids[1][0], kids[1][1]))
                if kids[1][0] == want_done_tag:
                    return msgs
        if len(buf) > 8 * 1024 * 1024:
            break
    return msgs

def _result_code(content: bytes) -> int:
    kids = ber_children(content)
    if kids and kids[0][0] == 0x0A:
        return int.from_bytes(kids[0][1] or b"\x00", "big")
    return -1

def _entry_attrs(content: bytes) -> Tuple[str, Dict[str, List[str]]]:
    kids = ber_children(content)
    dn = kids[0][1].decode("utf-8", "replace") if kids else ""
    attrs: Dict[str, List[str]] = {}
    if len(kids) > 1:
        for _t, pa in ber_children(kids[1][1]):
            pk = ber_children(pa)
            if len(pk) >= 2:
                name = pk[0][1].decode("utf-8", "replace")
                attrs[name.lower()] = [x[1].decode("utf-8", "replace") for x in ber_children(pk[1][1])]
    return dn, attrs

def probe(host: str, port: int = 389, timeout: float = 3.0) -> Dict[str, Any]:
    """Anonymous bind + RootDSE read + tiny one-level search. Read-only."""
    res: Dict[str, Any] = {"host": host, "port": port, "connected": False, "bind_code": None,
                           "rootdse": {}, "entries": 0, "error": "", "findings": []}
    deadline = time.time() + max(1.0, timeout * 3)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if port == 636:                 # ldaps; the certificate itself is not judged here
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
    except OSError as e:
        res["error"] = "connect failed: " + str(e); return res
    res["connected"] = True
    tgt = host + ":" + str(port)
    try:
        sock.settimeout(timeout)
        sock.sendall(ldap_bind_anon(1))
        msgs = _recv_messages(sock, 0x61, deadline)
        bind = [m for m in msgs if m[0] == 0x61]
        res["bind_code"] = _result_code(bind[0][1]) if bind else None
        if res["bind_code"] == 0:
            res["findings"].append(finding("LDX-090", tgt, 0, "anonymous simple bind → resultCode 0",
                                           context="live probe"))
        sock.sendall(ldap_search(2, "", 0, ["namingContexts", "supportedSASLMechanisms",
                                             "supportedExtension", "vendorName", "vendorVersion",
                                             "supportedLDAPVersion"]))
        msgs = _recv_messages(sock, 0x65, deadline)
        for tag, content in msgs:
            if tag == 0x64:
                _dn, attrs = _entry_attrs(content)
                res["rootdse"] = attrs
        rd = res["rootdse"]
        if rd:
            res["findings"].append(finding("LDX-091", tgt, 0, "namingContexts=" +
                                           ",".join(rd.get("namingcontexts", [])[:3]), context="live probe"))
            if "1.3.6.1.4.1.1466.20037" not in rd.get("supportedextension", []) and port != 636:
                res["findings"].append(finding("LDX-093", tgt, 0, "StartTLS OID not in supportedExtension",
                                               context="live probe"))
            mech = [m.upper() for m in rd.get("supportedsaslmechanisms", [])]
            if port != 636 and ({"PLAIN", "LOGIN"} & set(mech)):
                res["findings"].append(finding("LDX-094", tgt, 0, "SASL: " + ",".join(mech[:8]),
                                               context="live probe"))
            if rd.get("vendorversion"):
                res["findings"].append(finding("LDX-062", tgt, 0, "vendorVersion=" + rd["vendorversion"][0],
                                               context="live probe"))
            nc = rd.get("namingcontexts", [])
            if nc:
                sock.sendall(ldap_search(3, nc[0], 1, ["1.1"], size=5))
                msgs = _recv_messages(sock, 0x65, deadline)
                res["entries"] = sum(1 for m in msgs if m[0] == 0x64)
                if res["entries"]:
                    res["findings"].append(finding("LDX-092", tgt, 0, str(res["entries"]) +
                                                   " entr(y/ies) under " + nc[0] + " (size limit 5)",
                                                   context="live probe"))
        try:
            sock.sendall(ldap_unbind(4))
        except OSError:
            pass
    except (OSError, ValueError) as e:
        res["error"] = str(e)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return res
