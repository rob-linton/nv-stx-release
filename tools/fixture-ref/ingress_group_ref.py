#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.4.5 / SEAM-12 §3.9: the infrastructure IngressGroup `0x0B` value body v1
(`schema_id` 0x0340, the SEAM-03 owner nv-stx5's ruling of 15 November 2026), as mirrored in
`schemas/records/ingress-group.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, every element of a
repeated field written, fields in tag order), with no protobuf library and without the Rust codecs, so a defect on
either side shows up as a golden mismatch. All cases go in one file,
`schemas/records/net/fixtures/ingress-group-bodies/v1/cases.hex`, as blocks separated by a blank line (the
time-state-bodies block format, with a per-case `# message:` line).

    python3 -I tools/fixture-ref/ingress_group_ref.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/ingress_group_ref.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror and re-encode byte for byte; `expect: MD_VALUE_MALFORMED` cases
break one body rule each (`why` names it).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/net/fixtures/ingress-group-bodies/v1/cases.hex")


def varint(v):
    v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, v):
    """proto3 scalar (also bool and a code): omitted when 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    """proto3 singular bytes/string: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_elem(field, b):
    """One element of a repeated message or string: always written."""
    return key(field, 2) + varint(len(b)) + b


EQUAL, CAPACITY = 1, 2
OFF, V2 = 1, 2
SERVE, DRAIN, REMOVE = 1, 2, 3
MANAGED, CUSTOMER = 1, 2

GROUP = bytes([0x1B] * 16)


def d(base, **kw):
    out = dict(base)
    out.update(kw)
    return out


def alias(a):
    return f_bytes(1, a["name"]) + f_varint(2, a.get("vh", 0))


def endpoint(e):
    out = f_bytes(1, e["id"])
    for a in e["aliases"]:
        out += f_elem(2, alias(a))
    return out


def member(m):
    return (f_bytes(1, m["name"]) + f_bytes(2, m["node"]) + f_bytes(3, m["s3"]) + f_bytes(4, m.get("proxied", b""))
            + f_varint(5, m["port"]) + f_varint(6, m["weight"]) + f_varint(7, m["desired"]))


def frontend(f):
    out = f_bytes(1, f["id"]) + f_varint(2, f["mode"])
    for v in f["vips"]:
        out += f_elem(3, v)
    return out


def body(g):
    out = f_varint(1, g["schema"]) + f_bytes(2, g["group"]) + f_varint(3, g["revision"])
    for e in g["endpoints"]:
        out += f_elem(4, endpoint(e))
    for m in g["members"]:
        out += f_elem(5, member(m))
    out += f_varint(6, g["weights"]) + f_varint(7, g["slow_start"]) + f_varint(8, g["proxy"])
    for f in g["frontends"]:
        out += f_elem(9, frontend(f))
    return out + f_varint(10, g["drain"])


EP = dict(id=bytes([0xE1] * 16), aliases=[dict(name=b"s3.example.com", vh=1)])
M1 = dict(name=b"m_a1", node=bytes([0xA1] * 16), s3=b"198.51.100.11:9000", port=7444, weight=100, desired=SERVE)
M2 = dict(name=b"m_a2", node=bytes([0xA2] * 16), s3=b"198.51.100.12:9000", port=7444, weight=100, desired=DRAIN)
FE = dict(id=b"fe-01", mode=MANAGED, vips=[b"203.0.113.10:443"])
BASE = dict(schema=1, group=GROUP, revision=1, endpoints=[EP], members=[M1, M2], weights=EQUAL, slow_start=60,
            proxy=OFF, frontends=[FE], drain=120)

# the largest group the rules admit in every list (members, endpoints, frontends, vips, aliases at their bounds, kept
# inside the 64 KiB value bound with short aliases)
BIG = d(BASE,
        revision=0xFFFFFFFFFFFFFFFF,
        endpoints=[dict(id=bytes([0xE0, i]) + bytes([0x01] * 14),
                        aliases=[dict(name=b"e%d.example.com" % i)] if i else [dict(name=b"x%02d" % j) for j in range(16)])
                   for i in range(256)],
        members=[d(M1, name=b"m%02d" % i, node=bytes([0xB0, i]) + bytes([0x01] * 14),
                   s3=b"[2001:db8::%x]:9000" % (i + 1), proxied=b"[2001:db8::%x]:9001" % (i + 1),
                   weight=65535 if i == 0 else 0, desired=REMOVE if i == 63 else SERVE)
                 for i in range(64)],
        weights=CAPACITY, slow_start=65535, proxy=V2,
        frontends=[d(FE, id=b"fe-%02d" % i, mode=CUSTOMER if i else MANAGED,
                     vips=[b"203.0.113.%d:443" % j for j in range(16)] if i == 0 else [])
                   for i in range(16)],
        drain=900)

IG = "IngressGroup"

OK = {
    "group-minimal-equal": (IG, body(BASE)),
    "group-proxied-capacity": (IG, body(d(BASE, revision=42, weights=CAPACITY, proxy=V2, slow_start=0, drain=0,
                                          members=[d(M1, proxied=b"198.51.100.11:9001", weight=150),
                                                   d(M2, proxied=b"[2001:db8::2]:9001", weight=50)],
                                          frontends=[d(FE, mode=CUSTOMER,
                                                       vips=[b"203.0.113.10:443", b"[2001:db8::10]:443"])]))),
    "group-empty-lists": (IG, body(d(BASE, endpoints=[], members=[], frontends=[]))),
    "group-at-every-bound": (IG, body(BIG)),
}

BAD = {
    "schema-version-zero": (IG, body(d(BASE, schema=0)), "schema_version 0"),
    "schema-version-two": (IG, body(d(BASE, schema=2)), "schema_version 2"),
    "group-id-zero": (IG, body(d(BASE, group=bytes(16))), "group_id all zero"),
    "group-id-15": (IG, body(d(BASE, group=GROUP[:15])), "group_id 15 bytes"),
    "revision-zero": (IG, body(d(BASE, revision=0)), "revision 0"),
    "endpoints-257": (IG, body(d(BASE, endpoints=[d(EP, id=bytes([0xE0, i % 256, i // 256]) + bytes([1] * 13))
                                                  for i in range(257)])), "257 endpoints"),
    "endpoint-no-alias": (IG, body(d(BASE, endpoints=[d(EP, aliases=[])])), "an endpoint with no alias"),
    "endpoint-17-aliases": (IG, body(d(BASE, endpoints=[d(EP, aliases=[dict(name=b"a%d" % j) for j in range(17)])])),
                            "17 aliases"),
    "endpoint-duplicate": (IG, body(d(BASE, endpoints=[EP, EP])), "two endpoints share an id"),
    "alias-upper": (IG, body(d(BASE, endpoints=[d(EP, aliases=[dict(name=b"S3.example.com")])])), "alias upper case"),
    "alias-ip-literal": (IG, body(d(BASE, endpoints=[d(EP, aliases=[dict(name=b"203.0.113.10")])])), "alias IP"),
    "alias-trailing-dot": (IG, body(d(BASE, endpoints=[d(EP, aliases=[dict(name=b"s3.example.com.")])])),
                           "alias trailing dot"),
    "members-65": (IG, body(d(BASE, members=[d(M1, name=b"m%02d" % i, node=bytes([0xB0, i]) + bytes([1] * 14))
                                            for i in range(65)])), "65 members"),
    "member-name-not-token": (IG, body(d(BASE, members=[d(M1, name=b"1m")])), "member name starts with a digit"),
    "member-duplicate-name": (IG, body(d(BASE, members=[M1, d(M2, name=M1["name"])])), "two members share a name"),
    "member-node-zero": (IG, body(d(BASE, members=[d(M1, node=bytes(16))])), "node_id all zero"),
    "member-s3-not-canonical": (IG, body(d(BASE, members=[d(M1, s3=b"[2001:DB8::1]:9000")])),
                                "s3 not canonical (upper-case hex)"),
    "member-s3-no-port": (IG, body(d(BASE, members=[d(M1, s3=b"198.51.100.11")])), "s3 without a port"),
    "member-proxied-bad": (IG, body(d(BASE, members=[d(M1, proxied=b"proxied")])), "s3_proxied not an address"),
    "member-port-zero": (IG, body(d(BASE, members=[d(M1, port=0)])), "readiness_port 0"),
    "member-port-65536": (IG, body(d(BASE, members=[d(M1, port=65536)])), "readiness_port 65536"),
    "member-weight-65536": (IG, body(d(BASE, members=[d(M1, weight=65536)])), "weight 65536"),
    "member-desired-zero": (IG, body(d(BASE, members=[d(M1, desired=0)])), "desired 0"),
    "member-desired-four": (IG, body(d(BASE, members=[d(M1, desired=4)])), "desired 4"),
    "weights-zero": (IG, body(d(BASE, weights=0)), "weights 0"),
    "weights-three": (IG, body(d(BASE, weights=3)), "weights 3"),
    "slow-start-65536": (IG, body(d(BASE, slow_start=65536)), "slow_start_s 65536"),
    "proxy-zero": (IG, body(d(BASE, proxy=0)), "proxy_protocol 0"),
    "frontends-17": (IG, body(d(BASE, frontends=[d(FE, id=b"fe-%02d" % i) for i in range(17)])), "17 frontends"),
    "frontend-duplicate": (IG, body(d(BASE, frontends=[FE, FE])), "two frontends share an id"),
    "frontend-mode-zero": (IG, body(d(BASE, frontends=[d(FE, mode=0)])), "mode 0"),
    "frontend-17-vips": (IG, body(d(BASE, frontends=[d(FE, vips=[b"203.0.113.%d:443" % j for j in range(17)])])),
                         "17 vips"),
    "frontend-vip-bad": (IG, body(d(BASE, frontends=[d(FE, vips=[b"203.0.113.256:443"])])), "vip not an address"),
    "drain-901": (IG, body(d(BASE, drain=901)), "drain_bound_s 901"),
    "unknown-field": (IG, body(BASE) + key(11, 0) + b"\x01", "field 11 is not in v1"),
    "out-of-order": (IG, f_varint(3, 1) + body(d(BASE, revision=0)), "field 3 before field 1 (non-canonical)"),
    "non-minimal-varint": (IG, b"\x08\x81\x00" + body(d(BASE, schema=0)), "schema_version 1 as a 2-byte varint"),
    "truncated": (IG, body(BASE)[:-1], "wire: truncated"),
}


def render(name, message, expect, why, b):
    lines = [f"# name: {name}", f"# message: {message}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [b[i:i + 32].hex() for i in range(0, len(b), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, m, "ok", "", b) for n, (m, b) in OK.items()]
    blocks += [render(n, m, "MD_VALUE_MALFORMED", w, b) for n, (m, b, w) in BAD.items()]
    head = ("# SEAM-03 §3.4.5 / SEAM-12 §3.9 infrastructure IngressGroup 0x0B value body v1 (schema_id 0x0340) golden "
            "cases. GENERATED by tools/fixture-ref/ingress_group_ref.py; never edit by hand.\n\n")
    return head + "\n".join(blocks)


def main(mode):
    text = want()
    if mode == "--write":
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        open(OUT, "w", encoding="utf-8").write(text)
        print(f"wrote {OUT} ({len(OK)} ok, {len(BAD)} negative)")
        return 0
    have = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else None
    ok = have == text
    print("check:", f"ok ({len(OK) + len(BAD)} cases match)" if ok else "FAIL (cases.hex differs or is missing)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "--check"))
