#!/usr/bin/env python3
"""Independent reference check of a hybrid-kms@1 ClientHello (WP-M0-10 task 1, CT-KEY-35 off-card part).

Reads one TLS record as hex (from a file argument or stdin), parses the handshake ClientHello with the standard
library only, and checks the SEAM-15 §3.12.2 pins:

  * 0x0304 (TLS 1.3) is the only entry in supported_versions;
  * 0x11ec (X25519MLKEM768) is the only entry in supported_groups and the only key_share entry;
  * 0x1302 (TLS_AES_256_GCM_SHA384) is the only cipher suite (TLS_EMPTY_RENEGOTIATION_INFO_SCSV 0x00ff tolerated);
  * no early_data (42) and no pre_shared_key (41) extension.

Exit 0 when every check holds, 1 when any fails (each failure printed), 2 on malformed input.
Run with `python3 -I tools/fixture-ref/tls_hello.py <hexfile>`. Written from RFC 8446 §4.1.2/§4.2, not from rustls.
"""

import sys

GROUP_X25519MLKEM768 = 0x11EC
SUITE_AES_256_GCM_SHA384 = 0x1302
TLS13 = 0x0304
EXT_SUPPORTED_GROUPS = 10
EXT_PRE_SHARED_KEY = 41
EXT_EARLY_DATA = 42
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51
SCSV_RENEGOTIATION = 0x00FF


class Malformed(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise Malformed(f"truncated at offset {self.pos} (wanted {n} bytes)")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return int.from_bytes(self.take(2), "big")

    def u24(self):
        return int.from_bytes(self.take(3), "big")

    def vec(self, len_bytes):
        n = int.from_bytes(self.take(len_bytes), "big")
        return Reader(self.take(n))

    def done(self):
        return self.pos == len(self.data)


def u16_list(r):
    out = []
    while not r.done():
        out.append(r.u16())
    return out


def parse_client_hello(record):
    r = Reader(record)
    if r.u8() != 22:
        raise Malformed("not a handshake record")
    r.u16()  # legacy_record_version
    body = r.vec(2)
    if not r.done():
        raise Malformed("trailing bytes after the first record")
    if body.u8() != 1:
        raise Malformed("not a ClientHello")
    hs = Reader(body.take(body.u24()))
    hs.u16()  # legacy_version
    hs.take(32)  # random
    hs.vec(1)  # legacy_session_id
    suites = u16_list(hs.vec(2))
    hs.vec(1)  # legacy_compression_methods
    exts = {}
    order = []
    er = hs.vec(2)
    while not er.done():
        etype = er.u16()
        edata = er.vec(2)
        if etype in exts:
            raise Malformed(f"duplicate extension {etype}")
        exts[etype] = edata
        order.append(etype)
    if not hs.done():
        raise Malformed("trailing bytes in ClientHello")
    return suites, exts, order


def check(record):
    suites, exts, order = parse_client_hello(record)
    failures = []

    real_suites = [s for s in suites if s != SCSV_RENEGOTIATION]
    if real_suites != [SUITE_AES_256_GCM_SHA384]:
        failures.append(f"cipher_suites {[hex(s) for s in real_suites]} != [0x1302]")

    if EXT_SUPPORTED_VERSIONS not in exts:
        failures.append("supported_versions missing")
    else:
        versions = u16_list(exts[EXT_SUPPORTED_VERSIONS].vec(1))
        if versions != [TLS13]:
            failures.append(f"supported_versions {[hex(v) for v in versions]} != [0x304]")

    if EXT_SUPPORTED_GROUPS not in exts:
        failures.append("supported_groups missing")
    else:
        groups = u16_list(exts[EXT_SUPPORTED_GROUPS].vec(2))
        if groups != [GROUP_X25519MLKEM768]:
            failures.append(f"supported_groups {[hex(g) for g in groups]} != [0x11ec]")

    if EXT_KEY_SHARE not in exts:
        failures.append("key_share missing")
    else:
        ks = exts[EXT_KEY_SHARE].vec(2)
        shares = []
        while not ks.done():
            group = ks.u16()
            key = ks.vec(2)
            shares.append((group, len(key.data)))
        if [g for g, _ in shares] != [GROUP_X25519MLKEM768]:
            failures.append(f"key_share groups {[hex(g) for g, _ in shares]} != [0x11ec]")
        # X25519MLKEM768 client share: ML-KEM-768 encapsulation key (1184) || X25519 (32) (draft-ietf-tls-ecdhe-mlkem).
        elif shares[0][1] != 1216:
            failures.append(f"X25519MLKEM768 key_share length {shares[0][1]} != 1216")

    if EXT_EARLY_DATA in exts:
        failures.append("early_data extension present (0-RTT offered)")
    if EXT_PRE_SHARED_KEY in exts:
        failures.append("pre_shared_key extension present (resumption offered)")

    return failures, order


def main(argv):
    try:
        text = open(argv[1]).read() if len(argv) > 1 else sys.stdin.read()
        record = bytes.fromhex("".join(text.split()))
        failures, order = check(record)
    except (Malformed, ValueError) as e:
        print(f"tls_hello: malformed input: {e}")
        return 2
    print(f"tls_hello: extensions {order}")
    for f in failures:
        print(f"tls_hello: FAIL {f}")
    if failures:
        return 1
    print("tls_hello: PASS hybrid-kms@1 ClientHello (0x0304, 0x11ec groups+key_share, 0x1302, no early_data/psk)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
