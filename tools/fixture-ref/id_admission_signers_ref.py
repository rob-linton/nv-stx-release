#!/usr/bin/env python3
"""Independent reference for the SEAM-13 0.22 bed admission-signers file (§3.15a; CT-ID-66).

Written from the specification text, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- the §3.15a map {1: version 1, 2: trust_domain tstr "dev-<id>", 3: cluster_id bstr 16, 4: [1*16 {1: member_id bstr
  16, 2: public_key bstr 65}]}; IDs never all zero; members and keys distinct; keys valid uncompressed P-256 points;
- the P-256 points are computed here (G and 2G, affine doubling over the NIST P-256 prime field), so they are valid
  without any crypto library.

`--print` writes the vectors (to stdout, or the file given), `--check` rebuilds them and compares byte for byte.
Run: python3 -I tools/fixture-ref/id_admission_signers_ref.py [--print [PATH] | --check]
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "admission-signers-v1.txt")

# NIST P-256 (FIPS 186-4 D.1.2.3)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def double(x, y):
    lam = (3 * x * x + A) * pow(2 * y, P - 2, P) % P
    x3 = (lam * lam - 2 * x) % P
    return x3, (lam * (x - x3) - y) % P


def point(x, y):
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")
    raise ValueError("argument too large")


def enc(v):
    if isinstance(v, bool):
        raise TypeError
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def raw_map(pairs):
    """A map from already-encoded (key, value) pairs in the given order (for the order and duplicate negatives)."""
    return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def cases():
    g = point(GX, GY)
    g2 = point(*double(GX, GY))
    m1 = bytes(range(0x11, 0x21))
    m2 = bytes(range(0x21, 0x31))
    cluster = bytes(range(0xC0, 0xD0))
    members = [{1: m1, 2: g}, {1: m2, 2: g2}]
    good = {1: 1, 2: "dev-fsp01", 3: cluster, 4: members}
    out = [("ok-two", enc(good), "ok")]
    out.append(("ok-one", enc({1: 1, 2: "dev-a", 3: cluster, 4: members[:1]}), "ok"))
    out.append(("prod-domain", enc({**good, 2: "prod"}), "ProductionTrustDomain"))
    out.append(("version-2", enc({**good, 1: 2}), "UnsupportedVersion"))
    out.append(("extra-key", enc({**good, 5: 0}), "Malformed"))
    out.append(("no-members", enc({**good, 4: []}), "SignerCount"))
    out.append(("dup-member", enc({**good, 4: [{1: m1, 2: g}, {1: m1, 2: g2}]}), "Duplicate"))
    out.append(("dup-key", enc({**good, 4: [{1: m1, 2: g}, {1: m2, 2: g}]}), "Duplicate"))
    out.append(("zero-cluster", enc({**good, 3: bytes(16)}), "ZeroId"))
    out.append(("bad-point", enc({**good, 4: [{1: m1, 2: b"\x04" + bytes(64)}]}), "InvalidKey"))
    out.append(("short-key", enc({**good, 4: [{1: m1, 2: g[:64]}]}), "Malformed"))
    gd = enc(good)
    out.append(("trailing", gd + b"\x00", "Malformed"))
    # keys 2 then 1: not sorted by encoded bytes (D5)
    pairs = [(enc(k), enc(v)) for k, v in good.items()]
    out.append(("unsorted", raw_map([pairs[1], pairs[0]] + pairs[2:]), "Malformed"))
    # key 1 twice (D5)
    out.append(("dup-map-key", raw_map([pairs[0], pairs[0]] + pairs[1:]), "Malformed"))
    # version 1 written with a one-byte argument (0x18 0x01) instead of the shortest form (D4)
    out.append(("non-canonical", raw_map([(enc(1), b"\x18\x01")] + pairs[1:]), "Malformed"))
    return out


def render():
    lines = [
        "# SEAM-13 0.22 bed admission-signers vectors (CT-ID-66), written by",
        "# tools/fixture-ref/id_admission_signers_ref.py --print; --check reproduces them byte for byte.",
    ]
    for name, b, expect in cases():
        lines += [f"[case {name}]", f"bytes={b.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main():
    args = sys.argv[1:]
    if args[:1] == ["--print"] and len(args) <= 2:
        text = render()
        if len(args) == 2:
            with open(args[1], "w", encoding="ascii") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    if args == ["--check"]:
        with open(OUT, encoding="ascii") as f:
            have = f.read()
        if have != render():
            print("admission-signers vectors differ from the reference", file=sys.stderr)
            return 1
        print("admission-signers vectors: ok")
        return 0
    print("usage: id_admission_signers_ref.py --print [PATH] | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
