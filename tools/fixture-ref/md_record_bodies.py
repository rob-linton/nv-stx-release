#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.6.11 (0.13): the RecordDirectory `0x22` body v1 (`schema_id` 0x0307).

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, fields in tag order),
with no protobuf library and without the Rust codec, so a defect on either side shows up as a golden mismatch.
All cases go in one file, `schemas/records/md/fixtures/record-bodies/v1/cases.hex`, as blocks separated by a blank line.

    python3 -I tools/fixture-ref/md_record_bodies.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_record_bodies.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror to the values listed in the test and re-encode byte for byte.
`expect: MD_VALUE_MALFORMED` cases break one rule each (`why` names it: R1-R4, R9-R11, or `coverage:` for the S4.32
coverage rule). The locator bytes are test filler: MD carries the SEAM-04 80-byte locator verbatim and never interprets
it (R10).

S4.32 S5a: field 16 `coverage` (ProtectionCoverage) is laid by `coverage`; the cases without it are byte-identical to
the cases before it.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/md/fixtures/record-bodies/v1/cases.hex")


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
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_opt_varint(field, v):
    """proto3 `optional`: present (even when 0) unless None."""
    return b"" if v is None else key(field, 0) + varint(v)


def f_bytes(field, b):
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, body):
    return b"" if body is None else key(field, 2) + varint(len(body)) + body


def repr_tag(t):
    return f_varint(1, t["code"]) + f_varint(2, t["version"])


def representation(r):
    return (f_msg(1, None if r.get("comp") is None else repr_tag(r["comp"]))
            + f_msg(2, None if r.get("enc") is None else repr_tag(r["enc"]))
            + f_msg(3, None if r.get("chunk") is None else repr_tag(r["chunk"]))
            + f_varint(4, r.get("rver", 0)) + f_varint(5, r.get("csum", 0)))


def placement(p):
    return (f_bytes(1, p.get("node", b"")) + f_bytes(2, p.get("pool", b"")) + f_bytes(3, p.get("loc", b""))
            + f_varint(4, p.get("pgen", 0)) + f_varint(5, p.get("agen", 0)) + f_varint(6, p.get("flush", 0))
            + f_varint(7, p.get("qual", 0)) + f_varint(8, p.get("epoch", 0)))


def coverage(c):
    return (f_varint(1, 1 if c.get("below") else 0) + f_varint(2, c.get("distinct", 0))
            + f_varint(3, c.get("tol", 0)) + f_varint(4, c.get("level", 0)))


def entry(e):
    return (f_bytes(1, e.get("record", b"")) + f_bytes(2, e.get("domain", b""))
            + f_msg(3, None if e.get("repr") is None else representation(e["repr"]))
            + f_varint(4, e.get("logical", 0)) + f_varint(5, e.get("stored", 0))
            + b"".join(f_msg(6, placement(p)) for p in e.get("placements", []))
            + f_varint(7, e.get("state", 0)) + f_varint(8, e.get("live", 0))
            + f_opt_varint(9, e.get("retiring"))
            + f_varint(10, e.get("pins", 0)) + f_bytes(11, e.get("key_ref", b"")) + f_bytes(12, e.get("fp", b""))
            + f_msg(13, None if e.get("stripe") is None else (f_bytes(1, e["stripe"]) + f_varint(2, 1)))
            + f_varint(14, e.get("prg", 0)) + f_varint(15, e.get("crc", 0))
            + f_msg(16, None if e.get("cov") is None else coverage(e["cov"])))


RECORD = bytes([0x52] * 16)
DOMAIN = bytes([0x53] * 16)
NODE = bytes([0x4E] * 16)
POOL = bytes([0x50] * 16)
LOC = bytes(range(80))
REPR = {"comp": {"code": 0x0101, "version": 1}, "enc": {"code": 0x0201, "version": 1},
        "chunk": {"code": 0x0301, "version": 1}, "rver": 1, "csum": 1}
PLACE = {"node": NODE, "pool": POOL, "loc": LOC, "pgen": 3, "agen": 7, "flush": 1, "qual": 1, "epoch": 2}
LIVE = {"record": RECORD, "domain": DOMAIN, "repr": REPR, "logical": 1 << 20, "stored": (1 << 20) + 4096,
        "placements": [PLACE], "state": 2, "live": 1, "prg": 9, "crc": 0x1EDC6F41}


def d(base, **kw):
    return dict(base, **kw)


def drop(base, k):
    x = dict(base)
    del x[k]
    return x


# S4.32 S5a: three copies on three nodes; coverage levels are SEAM-11 DomainLevel codes (2 NODE, 3 SERVER)
THREE = [PLACE, d(PLACE, node=bytes([0x4F] * 16)), d(PLACE, node=bytes([0x51] * 16))]
SERVER3 = {"distinct": 3, "tol": 2, "level": 3}
UNBOUND = {"below": True, "distinct": 0, "tol": 0, "level": 2}

OK = {
    "live-protected": entry(LIVE),
    "retiring-with-key-ref": entry(d(LIVE, state=4, retiring=0, key_ref=bytes([0x4B] * 96), fp=bytes([0x46] * 32),
                                     placements=[PLACE, d(PLACE, node=bytes([0x4F] * 16), flush=99, qual=2)])),
    "coverage-server-three": entry(d(LIVE, placements=THREE, cov=SERVER3)),
    "coverage-below-policy-unbound": entry(d(LIVE, cov=UNBOUND)),
}

BAD = {
    "record-id-15": (entry(d(LIVE, record=RECORD[:15])), "R1/R9 record_id is 15 bytes"),
    "record-id-zero": (entry(d(LIVE, record=bytes(16))), "R1/R9 record_id all zero"),
    "domain-absent": (entry(drop(LIVE, "domain")), "R1 security_domain absent"),
    "representation-absent": (entry(drop(LIVE, "repr")), "R10 representation absent"),
    "compression-wrong-family": (entry(d(LIVE, repr=d(REPR, comp={"code": 0x0201, "version": 1}))),
                                 "R10 compression code from the encryption family"),
    "chunking-code-0x0300": (entry(d(LIVE, repr=d(REPR, chunk={"code": 0x0300, "version": 1}))),
                             "R10 family base code 0x0300 is invalid"),
    "checksum-code-0": (entry(d(LIVE, repr=drop(REPR, "csum"))), "R10 checksum_code 0"),
    "state-unspecified": (entry(drop(LIVE, "state")), "R2 protection_state 0"),
    "state-6": (entry(d(LIVE, state=6)), "R2 unknown protection_state"),
    "live-generation-0": (entry(drop(LIVE, "live")), "R10 live_generation 0"),
    "stored-length-0": (entry(drop(LIVE, "stored")), "R10 stored_length 0"),
    "no-placements": (entry(d(LIVE, placements=[])), "R11 placements empty"),
    "placements-9": (entry(d(LIVE, placements=[PLACE] * 9)), "R11 more than 8 placements"),
    "locator-79": (entry(d(LIVE, placements=[d(PLACE, loc=LOC[:79])])), "R10 locator not 80 bytes"),
    "node-zero": (entry(d(LIVE, placements=[d(PLACE, node=bytes(16))])), "R1/R11 kind-1 placement node_id zero"),
    "allocation-generation-0": (entry(d(LIVE, placements=[drop(PLACE, "agen")])), "R10 allocation_generation 0"),
    "flush-profile-0": (entry(d(LIVE, placements=[drop(PLACE, "flush")])), "R10 flush_profile 0"),
    "key-ref-95": (entry(d(LIVE, key_ref=bytes([0x4B] * 95))), "R11 key_ref not 96 bytes"),
    "fingerprint-65": (entry(d(LIVE, fp=bytes([0x46] * 65))), "R11 fingerprint above 64 bytes"),
    "retiring-without-ts": (entry(d(LIVE, state=4)), "R11 Retiring needs retiring_since_ts"),
    "protected-with-ts": (entry(d(LIVE, retiring=5)), "R11 retiring_since_ts only for Retiring/Retired"),
    "stripe-present": (entry(d(LIVE, stripe=bytes([0x45] * 16))), "R11 stripe is not part of v1"),
    "noncanonical-unknown-field": (entry(LIVE) + f_varint(99, 1), "R4 unknown field"),
    "noncanonical-explicit-default": (entry(LIVE) + key(10, 0) + b"\x00", "R4 pin_count_hint 0 encoded"),
    "truncated": (entry(LIVE)[:-1], "wire: truncated"),
    "coverage-empty": (entry(d(LIVE, cov={})), "coverage: level absent (an empty message)"),
    "coverage-level-6": (entry(d(LIVE, cov=d(UNBOUND, level=6))), "coverage: unknown level"),
    "coverage-tolerates-all": (entry(d(LIVE, cov={"distinct": 1, "tol": 1, "level": 3})),
                               "coverage: tolerated_servers not below distinct_servers"),
    "coverage-tolerates-unbound": (entry(d(LIVE, cov=d(UNBOUND, tol=1))), "coverage: tolerated_servers above 0 when unbound"),
    "coverage-distinct-above-placements": (entry(d(LIVE, cov={"distinct": 2, "tol": 1, "level": 3})),
                                           "coverage: distinct_servers above the placements"),
    "coverage-explicit-false": (entry(LIVE) + key(16, 2) + varint(4) + key(1, 0) + b"\x00" + f_varint(4, 3),
                                "R4 below_policy false encoded"),
}


def render(name, expect, why, body):
    lines = [f"# name: {name}", "# message: RecordDirectoryEntry", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [body[i:i + 32].hex() for i in range(0, len(body), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, "ok", "", b) for n, b in OK.items()]
    blocks += [render(n, "MD_VALUE_MALFORMED", w, b) for n, (b, w) in BAD.items()]
    head = ("# SEAM-03 §3.6.11 (0.13) RecordDirectoryEntry v1 golden cases. GENERATED by "
            "tools/fixture-ref/md_record_bodies.py; never edit by hand.\n\n")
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
