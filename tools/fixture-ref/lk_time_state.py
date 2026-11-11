#!/usr/bin/env python3
"""Independent reference for SEAM-06 §3.15.2 / SEAM-03 §3.4.5: the infrastructure value bodies v1 TimePolicy
(`0x0F`, `schema_id` 0x0603) and TimeFrontier (`0x16`, 0x0604), as mirrored in
`schemas/records/lk/time-policy.v1.proto` and `time-frontier.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, every element of a
repeated message written, fields in tag order), with no protobuf library and without the Rust codecs, so a defect on
either side shows up as a golden mismatch. All cases go in one file,
`schemas/records/lk/fixtures/time-state-bodies/v1/cases.hex`, as blocks separated by a blank line (the
platform-ownership-bodies block format, with a per-case `# message:` line).

    python3 -I tools/fixture-ref/lk_time_state.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/lk_time_state.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror and re-encode byte for byte; `expect: MD_VALUE_MALFORMED` cases
break one body rule each (`why` names it). The production-only rules (no test clock, min_agreeing >= 2) are not body
rules: the `bed-*` ok cases pass the body and are refused by `check_production` in the Rust test.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/lk/fixtures/time-state-bodies/v1/cases.hex")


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
    """proto3 scalar (also bool and enum): omitted when 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    """proto3 singular bytes/string: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, b):
    """One element of a repeated message: always written."""
    return key(field, 2) + varint(len(b)) + b


NTS = 1
TEST_CLOCK = 2
BASELINE = 1


def source(id, kind, endpoint=b"", anchor=b""):
    return f_bytes(1, id) + f_varint(2, kind) + f_bytes(3, endpoint) + f_bytes(4, anchor)


CF = dict(id=b"cloudflare", kind=NTS, endpoint=b"time.cloudflare.com:4460", anchor=b"bundle:nts-roots-v1")
NN = dict(id=b"netnod", kind=NTS, endpoint=b"nts.netnod.se:4460", anchor=b"bundle:nts-roots-v1")
TC = dict(id=b"tc", kind=TEST_CLOCK)

DEFAULT = dict(generation=1, sources=[CF, NN], min_agreeing=2, max_uncertainty=2000, drift=100, sample=32000,
               max_age=300000, forward=60000, rollback=2000, peer=5000, block_view=5000, hardening=BASELINE)


def d(base, **kw):
    out = dict(base)
    out.update(kw)
    return out


def policy(p):
    out = f_varint(1, p["generation"])
    for s in p["sources"]:
        out += f_msg(2, source(s["id"], s["kind"], s.get("endpoint", b""), s.get("anchor", b"")))
    for tag, name in [(3, "min_agreeing"), (4, "max_uncertainty"), (5, "drift"), (6, "sample"), (7, "max_age"),
                      (8, "forward"), (9, "rollback"), (10, "peer"), (11, "block_view"), (12, "hardening")]:
        out += f_varint(tag, p[name])
    return out


NODE = bytes(range(1, 17))
FRONTIER = dict(hwm=1794268800000, certified_by=NODE, generation=1, test_clock=0)


def frontier(f):
    return f_varint(1, f["hwm"]) + f_bytes(2, f["certified_by"]) + f_varint(3, f["generation"]) + \
        f_varint(4, f["test_clock"])


POL = "TimePolicy"
FRO = "TimeFrontier"

OK = {
    "policy-two-nts-defaults": (POL, policy(DEFAULT)),
    "policy-strict-sixteen": (POL, policy(d(DEFAULT, generation=7, hardening=2, min_agreeing=9,
                                            sources=[d(CF, id=b"s-%02d" % i) for i in range(16)]))),
    "bed-policy-test-clock": (POL, policy(d(DEFAULT, sources=[TC], min_agreeing=1))),
    "frontier-production": (FRO, frontier(FRONTIER)),
    "frontier-advanced": (FRO, frontier(d(FRONTIER, hwm=1794268832000, generation=2))),
    "bed-frontier-test-clock": (FRO, frontier(d(FRONTIER, test_clock=1))),
}

BAD = {
    "policy-generation-zero": (POL, policy(d(DEFAULT, generation=0)), "generation 0"),
    "policy-no-sources": (POL, policy(d(DEFAULT, sources=[], min_agreeing=0)), "no sources"),
    "policy-seventeen-sources": (POL, policy(d(DEFAULT, sources=[d(CF, id=b"s-%02d" % i) for i in range(17)])),
                                 "17 sources"),
    "policy-duplicate-ids": (POL, policy(d(DEFAULT, sources=[CF, d(NN, id=b"cloudflare")])), "duplicate id"),
    "policy-id-upper": (POL, policy(d(DEFAULT, sources=[d(CF, id=b"Cloudflare"), NN])), "id outside [a-z0-9._-]"),
    "policy-kind-zero": (POL, policy(d(DEFAULT, sources=[d(CF, kind=0), NN])), "kind 0"),
    "policy-nts-no-anchor": (POL, policy(d(DEFAULT, sources=[d(CF, anchor=b""), NN])), "nts without an anchor"),
    "policy-test-clock-with-endpoint": (POL, policy(d(DEFAULT, sources=[d(TC, endpoint=b"x:1")], min_agreeing=1)),
                                        "test clock with a reference"),
    "policy-min-above-sources": (POL, policy(d(DEFAULT, min_agreeing=3)), "min_agreeing above len(sources)"),
    "policy-uncertainty-zero": (POL, policy(d(DEFAULT, max_uncertainty=0)), "max_uncertainty 0"),
    "policy-sample-999": (POL, policy(d(DEFAULT, sample=999)), "sample_interval below 1000"),
    "policy-age-below-sample": (POL, policy(d(DEFAULT, max_age=31999)), "evidence_max_age below sample_interval"),
    "policy-rollback-60001": (POL, policy(d(DEFAULT, rollback=60001)), "rollback_tolerance above 60000"),
    "policy-hardening-zero": (POL, policy(d(DEFAULT, hardening=0)), "hardening 0"),
    "policy-unknown-field": (POL, policy(DEFAULT) + key(13, 0) + b"\x01", "field 13 is not in v1"),
    "policy-out-of-order": (POL, f_varint(3, 2) + policy(d(DEFAULT, min_agreeing=0)), "field 3 before field 1"),
    "frontier-hwm-zero": (FRO, frontier(d(FRONTIER, hwm=0)), "hwm_lower_ms 0"),
    "frontier-certifier-15": (FRO, frontier(d(FRONTIER, certified_by=NODE[:15])), "certified_by 15 bytes"),
    "frontier-certifier-nil": (FRO, frontier(d(FRONTIER, certified_by=bytes(16))), "certified_by all zero"),
    "frontier-generation-zero": (FRO, frontier(d(FRONTIER, generation=0)), "generation 0"),
    "frontier-unknown-field": (FRO, frontier(FRONTIER) + key(5, 0) + b"\x01", "field 5 is not in v1"),
    "frontier-truncated": (FRO, frontier(FRONTIER)[:-1], "wire: truncated"),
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
    head = ("# SEAM-06 §3.15.2 infrastructure value bodies v1 (0x0603 TimePolicy, 0x0604 TimeFrontier) golden cases. "
            "GENERATED by tools/fixture-ref/lk_time_state.py; never edit by hand.\n\n")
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
