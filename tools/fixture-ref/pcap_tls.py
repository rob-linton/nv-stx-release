#!/usr/bin/env python3
"""CT-KEY-35 wire-capture decoder (lab tooling, standard library only). Not written from rustls or any TLS library.

Reads a classic libpcap file (tcpdump -w), reassembles each TCP connection to one server port, and for each
connection writes the client->server and server->client byte streams and the client's first TLS record as hex (the
input of tools/fixture-ref/tls_hello.py). It then decodes the server's first TLS record by field name:

  * a ServerHello (RFC 8446 §4.1.3): legacy_version, random (and whether it is the HelloRetryRequest value),
    legacy_session_id_echo, cipher_suite, legacy_compression_method, and the extensions, with
    supported_versions.selected_version (§4.2.1) and key_share.server_share.group / key_exchange length (§4.2.8);
  * a plaintext alert (RFC 8446 §6): level and description.

Sources: libpcap file format (draft-ietf-opsawg-pcap; LINKTYPE_ETHERNET 1, LINKTYPE_LINUX_SLL 113, LINKTYPE_LINUX_SLL2
276, LINKTYPE_NULL 0, LINKTYPE_RAW 101), IPv4 RFC 791, IPv6 RFC 8200, TCP RFC 9293, TLS 1.3 RFC 8446, the
X25519MLKEM768 codepoint 0x11ec and its share sizes from draft-ietf-tls-ecdhe-mlkem (client 1184 + 32 = 1216 bytes,
server 1088 + 32 = 1120 bytes).

Usage:
  pcap_tls.py extract --port P --out DIR CAPTURE.pcap   one JSON line per connection (SYN order); files in DIR
  pcap_tls.py server-hello S2C.bin                     decode the first server record of a stream
Exit codes: extract 0 when every connection reassembled without a gap, 1 otherwise, 2 on malformed input;
server-hello 0 when the first server record is a ServerHello selecting 0x0304, 0x1302 and 0x11ec with a 1120-byte
share (and is not a HelloRetryRequest), 1 for anything else (an alert included), 2 on malformed input.
"""

import json
import os
import struct
import sys

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # RFC 8446 §4.1.3
GROUPS = {0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x11EC: "X25519MLKEM768"}
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
EXTS = {0: "server_name", 10: "supported_groups", 13: "signature_algorithms", 41: "pre_shared_key",
        42: "early_data", 43: "supported_versions", 44: "cookie", 51: "key_share"}
CONTENT = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}
ALERT_LEVEL = {1: "warning", 2: "fatal"}
ALERT_DESC = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
              42: "bad_certificate", 47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error",
              51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
              109: "missing_extension", 110: "unsupported_extension", 116: "certificate_required",
              120: "no_application_protocol"}
X25519MLKEM768_SERVER_SHARE = 1088 + 32


class Malformed(Exception):
    pass


def u16(b, o):
    if o + 2 > len(b):
        raise Malformed(f"truncated u16 at {o}")
    return struct.unpack_from(">H", b, o)[0]


# ---------------------------------------------------------------- pcap, link, IP, TCP

def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        raise Malformed("shorter than a pcap header")
    magic = data[:4]
    table = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic == b"\x0a\x0d\x0d\x0a":
        raise Malformed("pcapng is not supported (capture with tcpdump -w, classic pcap)")
    if magic not in table:
        raise Malformed(f"unknown pcap magic {magic.hex()}")
    end, tick = table[magic]
    linktype = struct.unpack_from(end + "I", data, 20)[0] & 0x0FFFFFFF
    off, pkts = 24, []
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack_from(end + "IIII", data, off)
        off += 16
        if off + incl > len(data):
            raise Malformed(f"truncated packet record at {off}")
        if incl < orig:
            raise Malformed(f"packet at {off} was cut by the snap length ({incl} < {orig}); capture with -s 0")
        pkts.append((sec + frac * tick, data[off:off + incl]))
        off += incl
    if off != len(data):
        raise Malformed("trailing bytes after the last packet record")
    return linktype, pkts


def ip_payload(linktype, frame):
    """Returns (src, dst, proto, l4 bytes) or None for a non-IP frame."""
    if linktype == 1:  # Ethernet II: dst(6) src(6) ethertype(2)
        etype, l3 = u16(frame, 12), frame[14:]
    elif linktype == 113:  # Linux cooked v1: 16 bytes, protocol at 14
        etype, l3 = u16(frame, 14), frame[16:]
    elif linktype == 276:  # Linux cooked v2: 20 bytes, protocol at 0
        etype, l3 = u16(frame, 0), frame[20:]
    elif linktype == 0:  # BSD loopback: 4-byte host-order family
        fam = struct.unpack_from("<I", frame, 0)[0]
        etype, l3 = {2: 0x0800, 10: 0x86DD, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}.get(fam, 0), frame[4:]
    elif linktype in (101, 12):  # raw IP
        etype, l3 = (0x0800 if frame[0] >> 4 == 4 else 0x86DD), frame
    else:
        raise Malformed(f"unsupported linktype {linktype}")
    if etype == 0x0800:  # IPv4, RFC 791
        ihl = (l3[0] & 0x0F) * 4
        total = u16(l3, 2)
        if (l3[0] >> 4) != 4 or ihl < 20 or total > len(l3):
            raise Malformed("bad IPv4 header")
        if u16(l3, 6) & 0x3FFF:
            raise Malformed("fragmented IPv4 packet (not handled)")
        return l3[12:16], l3[16:20], l3[9], l3[ihl:total]
    if etype == 0x86DD:  # IPv6, RFC 8200 (no extension headers handled)
        plen = u16(l3, 4)
        return l3[8:24], l3[24:40], l3[6], l3[40:40 + plen]
    return None


def ip_text(a):
    if len(a) == 4:
        return ".".join(str(x) for x in a)
    return ":".join(a[i:i + 2].hex() for i in range(0, 16, 2))


def tcp_segments(linktype, pkts):
    for t, frame in pkts:
        ip = ip_payload(linktype, frame)
        if ip is None or ip[2] != 6:
            continue
        src, dst, _, seg = ip
        sport, dport = u16(seg, 0), u16(seg, 2)
        seq = struct.unpack_from(">I", seg, 4)[0]
        doff = (seg[12] >> 4) * 4
        flags = seg[13]
        if doff < 20 or doff > len(seg):
            raise Malformed("bad TCP data offset")
        yield t, (ip_text(src), sport), (ip_text(dst), dport), seq, flags, seg[doff:]


SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04


def connections(linktype, pkts, port):
    conns = {}
    order = []
    for t, s, d, seq, flags, payload in tcp_segments(linktype, pkts):
        if port not in (s[1], d[1]):
            continue
        key = frozenset((s, d))
        c = conns.get(key)
        if flags & SYN and not flags & ACK:  # the client's SYN opens a connection (RFC 9293 §3.5)
            c = {"client": s, "server": d, "t_syn": t, "isn": {s: seq}, "segs": {s: [], d: []}, "flags": []}
            conns[key] = c
            order.append(c)
            continue
        if c is None:
            continue  # a stream whose SYN was not captured is never guessed at
        if flags & SYN and flags & ACK:
            c["isn"][s] = seq
            continue
        if flags & (FIN | RST):
            c["flags"].append(("FIN" if flags & FIN else "RST", s == c["client"], t))
        if payload:
            c["segs"][s].append((seq, payload))
    return order


def reassemble(isn, segs):
    """Bytes in sequence order from ISN+1; overlapping copies must agree. Returns (stream, gap?)."""
    if isn is None:
        return b"", bool(segs)
    base = (isn + 1) & 0xFFFFFFFF
    pieces = sorted(((seq - base) & 0xFFFFFFFF, p) for seq, p in segs)
    out = bytearray()
    for off, p in pieces:
        if off > len(out):
            return bytes(out), True
        overlap = out[off:off + len(p)]
        if overlap != p[:len(overlap)]:
            raise Malformed(f"retransmitted bytes at offset {off} differ from the first copy")
        out += p[len(overlap):]
    return bytes(out), False


# ---------------------------------------------------------------- TLS (RFC 8446)

def first_record(stream):
    if len(stream) < 5:
        raise Malformed("stream shorter than a record header")
    n = u16(stream, 3)
    if len(stream) < 5 + n:
        raise Malformed("first record truncated")
    return stream[0], u16(stream, 1), stream[5:5 + n], stream[:5 + n]


def decode_server_first(stream):
    ctype, rver, frag, _ = first_record(stream)
    out = {"record": {"content_type": ctype, "content_type_name": CONTENT.get(ctype, "unknown"),
                      "legacy_record_version": f"0x{rver:04x}", "length": len(frag)}}
    if ctype == 21:
        if len(frag) != 2:
            raise Malformed("alert fragment is not 2 bytes")
        out["alert"] = {"level": frag[0], "level_name": ALERT_LEVEL.get(frag[0], "unknown"),
                        "description": frag[1], "description_name": ALERT_DESC.get(frag[1], "unknown")}
        return out
    if ctype != 22:
        return out
    if frag[0] != 2:
        out["handshake"] = {"msg_type": frag[0]}
        return out
    hlen = int.from_bytes(frag[1:4], "big")
    body = frag[4:4 + hlen]
    if len(body) != hlen:
        raise Malformed("ServerHello spans records (not handled)")
    o = 0
    legacy_version = u16(body, o); o += 2
    random = body[o:o + 32]; o += 32
    sid_len = body[o]; o += 1
    sid = body[o:o + sid_len]; o += sid_len
    suite = u16(body, o); o += 2
    comp = body[o]; o += 1
    ext_total = u16(body, o); o += 2
    end = o + ext_total
    if end != len(body):
        raise Malformed("ServerHello extensions length does not match the body")
    exts = []
    sh = {"msg_type": 2, "msg_type_name": "server_hello", "length": hlen,
          "legacy_version": f"0x{legacy_version:04x}", "random": random.hex(),
          "hello_retry_request": random == HRR_RANDOM, "legacy_session_id_echo_len": len(sid),
          "cipher_suite": f"0x{suite:04x}", "cipher_suite_name": SUITES.get(suite, "unknown"),
          "legacy_compression_method": comp, "extensions": exts}
    while o < end:
        et = u16(body, o)
        el = u16(body, o + 2)
        ed = body[o + 4:o + 4 + el]
        if len(ed) != el:
            raise Malformed(f"extension {et} truncated")
        o += 4 + el
        exts.append({"type": et, "name": EXTS.get(et, "unknown"), "length": el})
        if et == 43:  # supported_versions in a ServerHello: selected_version (§4.2.1)
            if el != 2:
                raise Malformed("supported_versions in a ServerHello is not 2 bytes")
            sh["supported_versions.selected_version"] = f"0x{u16(ed, 0):04x}"
        elif et == 51:  # key_share (§4.2.8): KeyShareEntry, or selected_group alone in a HelloRetryRequest
            g = u16(ed, 0)
            sh["key_share.group"] = f"0x{g:04x}"
            sh["key_share.group_name"] = GROUPS.get(g, "unknown")
            if el == 2:
                sh["key_share.form"] = "selected_group (HelloRetryRequest)"
            else:
                kl = u16(ed, 2)
                if 4 + kl != el:
                    raise Malformed("key_share entry length mismatch")
                sh["key_share.key_exchange_length"] = kl
    out["handshake"] = sh
    return out


def server_verdict(d):
    sh = d.get("handshake")
    if not sh or sh.get("msg_type") != 2:
        return False, "no ServerHello first"
    checks = [
        (not sh["hello_retry_request"], "HelloRetryRequest"),
        (sh.get("supported_versions.selected_version") == "0x0304", "selected_version != 0x0304"),
        (sh["cipher_suite"] == "0x1302", "cipher_suite != 0x1302"),
        (sh.get("key_share.group") == "0x11ec", "key_share.group != 0x11ec"),
        (sh.get("key_share.key_exchange_length") == X25519MLKEM768_SERVER_SHARE,
         f"key_exchange length != {X25519MLKEM768_SERVER_SHARE}"),
    ]
    fails = [why for ok, why in checks if not ok]
    return not fails, "; ".join(fails) or "PASS hybrid-kms@1 ServerHello (0x0304, 0x1302, 0x11ec, 1120-byte share)"


# ---------------------------------------------------------------- commands

def cmd_extract(port, out, path):
    os.makedirs(out, exist_ok=True)
    linktype, pkts = read_pcap(path)
    conns = connections(linktype, pkts, port)
    rc = 0
    for i, c in enumerate(conns):
        cl, sv = c["client"], c["server"]
        c2s, gap_c = reassemble(c["isn"].get(cl), c["segs"][cl])
        s2c, gap_s = reassemble(c["isn"].get(sv), c["segs"][sv])
        open(f"{out}/conn-{i}.c2s.bin", "wb").write(c2s)
        open(f"{out}/conn-{i}.s2c.bin", "wb").write(s2c)
        line = {"conn": i, "t_syn": round(c["t_syn"], 6), "client": f"{cl[0]}:{cl[1]}", "server": f"{sv[0]}:{sv[1]}",
                "c2s_bytes": len(c2s), "s2c_bytes": len(s2c), "gap": gap_c or gap_s,
                "close": [f"{k}-from-{'client' if fc else 'server'}" for k, fc, _ in c["flags"]]}
        try:
            ctype, _, _, rec = first_record(c2s)
            line["client_first_record"] = {"content_type": ctype, "bytes": len(rec)}
            open(f"{out}/conn-{i}.client-record.hex", "w").write(rec.hex() + "\n")
        except Malformed as e:
            line["client_first_record"] = f"malformed: {e}"
        try:
            d = decode_server_first(s2c)
            ok, why = server_verdict(d)
            line["server_first"] = d
            line["server_hello_verdict"] = why
        except Malformed as e:
            line["server_first"] = f"malformed: {e}"
        if line["gap"]:
            rc = 1
        print(json.dumps(line, sort_keys=True))
    print(json.dumps({"summary": {"linktype": linktype, "packets": len(pkts), "connections": len(conns),
                                  "port": port}}))
    return rc


def main(argv):
    try:
        if len(argv) == 3 and argv[1] == "server-hello":
            d = decode_server_first(open(argv[2], "rb").read())
            ok, why = server_verdict(d)
            print(json.dumps(d, sort_keys=True))
            print(f"server_hello: {why}")
            return 0 if ok else 1
        if len(argv) == 7 and argv[1] == "extract" and argv[2] == "--port" and argv[4] == "--out":
            return cmd_extract(int(argv[3]), argv[5], argv[6])
    except (Malformed, ValueError, IndexError) as e:
        print(f"pcap_tls: malformed input: {e}")
        return 2
    print(__doc__.split("Usage:")[1].split("Exit codes")[0].rstrip())
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
