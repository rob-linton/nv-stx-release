#!/usr/bin/env python3
"""Independent reference for the host-journal record_type 0x8012 RecoveryPolicy, payload_version 1: golden vectors for
crates/nv-stx-mgmt-api (`recovery`). Written from the CDDL rule recovery-policy-v1 in
schemas/records/mgmt/host-journal-mgt.v1.cddl (SEAM-17 §3.19; WP-D1-18 slice 1a rulings D118a-R1 with nv-stx7's
SEAM-14 amendment for key 2.3, 8 November 2026) with its own stdlib hand-encoder (RFC 8949 §4.2.1: shortest heads,
definite lengths, map keys sorted by their encoded bytes), never from the Rust codec.

One map with uint keys:
  1 policy_generation (uint >= 1), 2 keys (array of 1..8 maps), 4 set_unix_ms (uint). Key 3 is reserved and refused.
Each key map: 1 alg (1 ed25519; 0, the reserved 2 and any other code refused as UnknownAlg), 2 public_key (bstr 32),
? 3 principal_id (bstr 16, never all-zero), 4 key_generation (uint, 1..policy_generation). Keys are sorted bytewise
by public_key with no public_key twice. Unknown keys at either level and any payload_version other than 1 are refused.

Lines:
  accept <label> <expect> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, UnknownAlg, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<expect> is gen=<n>;ms=<n>;keys=<k>[,<k>...] with <k> = <alg>:<public_key hex>:<key_generation>:<principal hex>|-
<bytes> is lowercase hex.

Run: python3 -I tools/fixture-ref/recovery_policy_ref.py [--print | --check]
(--print writes the vector file's text to stdout; --check compares it with the committed file.)
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-mgmt-api", "tests", "vectors", "host-journal-mgt-recovery-policy-v1.txt")


def head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


def enc(v):
    if isinstance(v, int):
        assert v >= 0
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def raw_map(pairs):
    """A map in the given entry order (to build non-canonical bytes)."""
    return head(5, len(pairs)) + b"".join(enc(k) + enc(x) for k, x in pairs)


PK1, PK2, PK3 = bytes([0x11] * 32), bytes([0x22] * 32), bytes([0x33] * 32)
PID = bytes([0x40] + [0] * 14 + [0x2A])
MS = 1762560000000


def k(pk, kg, alg=1, pid=None, extra=None):
    m = {1: alg, 2: pk, 4: kg}
    if pid is not None:
        m[3] = pid
    if extra:
        m.update(extra)
    return m


def policy(gen, keys, ms=MS, extra=None, drop=None):
    m = {1: gen, 2: keys, 4: ms}
    if extra:
        m.update(extra)
    if drop is not None:
        del m[drop]
    return m


def expect(gen, keys, ms=MS):
    parts = []
    for x in keys:
        pid = x.get(3)
        parts.append("%d:%s:%d:%s" % (x[1], x[2].hex(), x[4], pid.hex() if pid else "-"))
    return "gen=%d;ms=%d;keys=%s" % (gen, ms, ",".join(parts))


def vectors():
    acc = []

    def accept(label, gen, keys, ms=MS):
        acc.append("accept %s %s %s" % (label, expect(gen, keys, ms), enc(policy(gen, keys, ms)).hex()))

    accept("one-key-no-principal", 1, [k(PK1, 1)])
    accept("two-keys-carried-and-new", 3, [k(PK1, 1), k(PK3, 3)], ms=0)
    accept("principal-present", 2, [k(PK1, 1, pid=PID), k(PK2, 2)])
    accept("eight-keys", 8, [k(bytes([i] * 32), i) for i in range(1, 9)])

    def refuse(label, cls, b):
        acc.append("refuse %s %s %s" % (label, cls, b.hex()))

    one = [k(PK1, 1)]
    refuse("reserved-key-3", "UnknownKey", enc(policy(1, one, extra={3: []})))
    refuse("unknown-key-5", "UnknownKey", enc(policy(1, one, extra={5: 0})))
    refuse("unknown-key-0", "UnknownKey", enc(policy(1, one, extra={0: 0})))
    refuse("entry-unknown-key-5", "UnknownKey", enc(policy(1, [k(PK1, 1, extra={5: 0})])))
    refuse("alg-0", "UnknownAlg", enc(policy(1, [k(PK1, 1, alg=0)])))
    refuse("alg-2-ml-dsa-65-reserved", "UnknownAlg", enc(policy(1, [k(PK1, 1, alg=2)])))
    refuse("alg-3", "UnknownAlg", enc(policy(1, [k(PK1, 1, alg=3)])))
    refuse("principal-15-bytes", "Rule", enc(policy(1, [k(PK1, 1, pid=PID[:15])])))
    refuse("principal-17-bytes", "Rule", enc(policy(1, [k(PK1, 1, pid=PID + b"\x00")])))
    refuse("principal-all-zero", "Rule", enc(policy(1, [k(PK1, 1, pid=bytes(16))])))
    refuse("principal-text-form", "Rule", enc(policy(1, [k(PK1, 1, pid="pr_20000000000000000000000035")])))
    refuse("principal-uint", "Rule", enc(policy(1, [k(PK1, 1, pid=1)])))
    refuse("public-key-31-bytes", "Rule", enc(policy(1, [k(PK1[:31], 1)])))
    refuse("public-key-33-bytes", "Rule", enc(policy(1, [k(PK1 + b"\x00", 1)])))
    refuse("generation-0", "Rule", enc(policy(0, [k(PK1, 0)])))
    refuse("keys-empty", "Rule", enc(policy(1, [])))
    refuse("keys-9", "Rule", enc(policy(9, [k(bytes([i] * 32), 1) for i in range(1, 10)])))
    refuse("keys-unsorted", "Rule", enc(policy(1, [k(PK2, 1), k(PK1, 1)])))
    refuse("keys-duplicate", "Rule", enc(policy(1, [k(PK1, 1), k(PK1, 1)])))
    refuse("key-generation-0", "Rule", enc(policy(1, [k(PK1, 0)])))
    refuse("key-generation-above-policy", "Rule", enc(policy(1, [k(PK1, 2)])))
    refuse("missing-set-unix-ms", "Rule", enc(policy(1, one, drop=4)))
    refuse("missing-alg", "Rule", enc(policy(1, [{2: PK1, 4: 1}])))
    refuse("keys-not-an-array", "Rule", enc(policy(1, k(PK1, 1))))
    refuse("not-a-map", "Rule", enc([1, one, MS]))
    refuse("map-keys-not-sorted", "Malformed", raw_map([(2, one), (1, 1), (4, MS)]))
    refuse("trailing-byte", "Malformed", enc(policy(1, one)) + b"\x00")
    for v in (0, 2):
        acc.append("refuse-version version-%d %d %s" % (v, v, enc(policy(1, one)).hex()))
    return acc


def text():
    lines = [
        "# SEAM-17 0x8012 RecoveryPolicy payload v1 (WP-D1-18 slice 1a): generated by "
        "tools/fixture-ref/recovery_policy_ref.py"
    ]
    return "\n".join(lines + vectors()) + "\n"


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--print"
    t = text()
    if mode == "--print":
        sys.stdout.write(t)
        return 0
    if mode == "--check":
        with open(OUT, encoding="utf-8") as f:
            ok = f.read() == t
        print("recovery_policy_ref: %s" % ("ok" if ok else "MISMATCH"))
        return 0 if ok else 1
    print("usage: recovery_policy_ref.py [--print | --check]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
