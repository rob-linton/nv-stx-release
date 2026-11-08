#!/usr/bin/env python3
"""Independent reference for the SEAM-08 nvrpc/1 HELLO negotiation (§3.6, §5): the CT-RPC-03 golden matrix for
crates/nv-stx-rpc.

Written from the SEAM-08 text, not from the Rust code:
- §5: registered feature bits are 0-19, 21, 22 and 64; every other bit is reserved and must be zero.
- §3.6 versions: pick the highest common major; the minor informs optional fields only (never rejects). A range with
  major_min 0 or major_min > major_max is malformed.
- §3.6 features: the session fails if either side's required set is not a subset of the other's supported set; the
  enabled set is the intersection; INV-RPC-05: an unknown required feature rejects, never strips. An offer that
  requires a bit it does not support is malformed.
- §3.6 limits: max_frame_body, max_streams and initial_event_credits agree on the minimum of both; max_frame_body is
  also capped at 1 MiB (§3.3).

- §5 staged rollout ([ARCH], CONF §1.3 L74): a newer peer advertises bits this release does not know. Our own offer
  is strict (a bit outside the registry is a build defect, ReservedBit). In the peer's offer an unknown REQUIRED bit
  is RequiredFeatureUnknown (status 7, §3.4 `required` row: "reject ... never ignore") and an unknown SUPPORTED bit is
  ignored: the enabled set is an intersection with our registered-only supported set, so it can never be enabled.

Evaluation order (one failure reported): versions (ours, then theirs, then overlap); our offer (reserved bits, then
required within supported); the peer's offer (unknown required bits, then required within supported); features (the
peer's required against our supported, then ours against the peer's); then limits.

Output: one case per line, tab-separated: name, our supported, our required, our versions (min,max,minor), our limits
(body,streams,credits), their supported, their required, their versions, their limits, expectation. Feature sets are
hex u128 without 0x. The expectation is `ok enabled=<hex> major=<n> limits=<body>,<streams>,<credits>` or
`err <Reason>`.
Regenerate: python3 -I tools/fixture-ref/nvrpc_negotiation.py schemas/rpc/v1/fixtures/negotiation.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/nvrpc_negotiation.py --check schemas/rpc/v1/fixtures/negotiation.v1/cases.tsv
"""
import sys

REGISTERED = (1 << 20) - 1 | 1 << 21 | 1 << 22 | 1 << 64
HARD = 1 << 20


def b(*bits):
    v = 0
    for x in bits:
        v |= 1 << x
    return v


def evaluate(ours, theirs):
    for side in (ours, theirs):
        lo, hi, _minor = side["ver"]
        if lo == 0 or lo > hi:
            return "err BadVersionRange"
    hi = min(ours["ver"][1], theirs["ver"][1])
    lo = max(ours["ver"][0], theirs["ver"][0])
    if lo > hi:
        return "err NoCommonMajor"
    # Our own offer is strict: a bit outside the registry is our build defect.
    if (ours["sup"] | ours["req"]) & ~REGISTERED:
        return "err ReservedBit"
    if ours["req"] & ~ours["sup"]:
        return "err RequiredNotSupported"
    # The peer's offer under the §5 staged rollout: an unknown required bit is status 7 (§3.4 `required` row,
    # INV-RPC-05); an unknown supported bit is ignored (the intersection could never enable it).
    if theirs["req"] & ~REGISTERED:
        return "err RequiredFeatureUnknown"
    if theirs["req"] & ~theirs["sup"]:
        return "err RequiredNotSupported"
    if theirs["req"] & ~ours["sup"]:
        return "err RequiredFeatureUnknown"
    if ours["req"] & ~theirs["sup"]:
        return "err PeerLacksRequired"
    enabled = ours["sup"] & theirs["sup"]
    lim = [min(a, c) for a, c in zip(ours["lim"], theirs["lim"])]
    lim[0] = min(lim[0], HARD)
    return f"ok enabled={enabled:x} major={hi} limits={lim[0]},{lim[1]},{lim[2]}"


def side(sup, req, ver=(1, 1, 0), lim=(65536, 128, 8)):
    return {"sup": sup, "req": req, "ver": ver, "lim": lim}


CORE = b(0)
BASE = b(0, 1, 5, 11)  # core.v1, transport.local-owned, permit.sha256, reconcile.fence: the DEV-0 set


def cases():
    c = []
    add = lambda name, o, t: c.append((name, o, t))
    add("identical-dev0", side(BASE, BASE), side(BASE, BASE))
    add("enabled-is-intersection", side(BASE | b(7), CORE), side(BASE | b(13), CORE))
    add("optional-bit-one-side", side(BASE | b(8), CORE), side(BASE, CORE))
    add("peer-optional-unknown-to-us", side(BASE, CORE), side(BASE | b(9), CORE))
    add("empty-offers", side(0, 0), side(0, 0))
    add("bit-64-supported-both", side(BASE | b(64), CORE), side(BASE | b(64), CORE))
    add("bit-16-required-both", side(BASE | b(16), b(16)), side(BASE | b(16), b(16)))
    add("peer-requires-unbuilt-registered", side(BASE, CORE), side(BASE | b(8), b(0, 8)))
    add("peer-requires-bit-64", side(BASE, CORE), side(BASE | b(64), b(64)))
    add("we-require-peer-lacks", side(BASE | b(13), b(13)), side(BASE, CORE))
    add("both-require-each-lacks", side(BASE | b(13), b(13)), side(BASE | b(14), b(14)))
    # bit 30 stands for an unregistered bit (bit 17 is exec.complete-continuation and bit 18 permit.crc32c since
    # 7 November 2026, bit 19 transport.local-relay, bit 21 meta.list-versions since 9 November 2026; bit 20 is held by
    # the open #1367, so the low bits are no longer a stable "unknown" choice)
    add("peer-reserved-supported", side(BASE, CORE), side(BASE | b(30), CORE))
    add("peer-reserved-required", side(BASE, CORE), side(BASE | b(127), b(127)))
    add("peer-reserved-bit-63", side(BASE, CORE), side(BASE | b(63), CORE))
    add("our-reserved-supported", side(BASE | b(65), CORE), side(BASE, CORE))
    add("peer-requires-not-supported", side(BASE, CORE), side(CORE, b(11)))
    add("we-require-not-supported", side(CORE, b(5)), side(BASE, CORE))
    add("major-equal-minor-differs", side(BASE, CORE, (1, 1, 0)), side(BASE, CORE, (1, 1, 9)))
    add("major-overlap-highest", side(BASE, CORE, (1, 3, 0)), side(BASE, CORE, (2, 5, 0)))
    add("major-overlap-highest-swapped", side(BASE, CORE, (2, 5, 0)), side(BASE, CORE, (1, 3, 0)))
    add("major-disjoint", side(BASE, CORE, (1, 1, 0)), side(BASE, CORE, (2, 2, 0)))
    add("major-touching", side(BASE, CORE, (1, 2, 0)), side(BASE, CORE, (2, 3, 0)))
    add("our-major-min-zero", side(BASE, CORE, (0, 1, 0)), side(BASE, CORE))
    add("peer-major-inverted", side(BASE, CORE), side(BASE, CORE, (3, 2, 0)))
    add("version-wins-over-features", side(BASE, CORE, (1, 1, 0)), side(BASE | b(30), b(30), (2, 2, 0)))
    add("peer-unknown-supported-and-unbuilt-required", side(BASE, CORE), side(b(0, 8, 30), b(8)))
    # nv-stx7's #422 advisory (a): an unknown required bit the peer does not even list as supported is status 7, so the
    # unknown-required check runs before the required-within-supported check
    add("peer-requires-unknown-unlisted", side(BASE, CORE), side(BASE, b(30)))
    add("newer-minor-peer", side(BASE, CORE), side(BASE | b(30), CORE, (1, 1, 1)))
    add("newer-peer-requires-new-bit", side(BASE, CORE), side(BASE | b(30), b(0, 30), (1, 1, 1)))
    add("our-reserved-required", side(BASE | b(30), b(30)), side(BASE, CORE))
    add("limits-minimum", side(BASE, CORE, lim=(65536, 100, 8)), side(BASE, CORE, lim=(200000, 50, 16)))
    add("limits-body-capped", side(BASE, CORE, lim=(4294967295, 10, 1)), side(BASE, CORE, lim=(4294967295, 20, 2)))
    add("limits-zero-passes", side(BASE, CORE, lim=(0, 0, 0)), side(BASE, CORE, lim=(10, 10, 10)))
    return c


def fmt(s):
    return "\t".join([
        f"{s['sup']:x}", f"{s['req']:x}",
        ",".join(str(x) for x in s["ver"]), ",".join(str(x) for x in s["lim"]),
    ])


def render():
    out = ["# name\tour_sup\tour_req\tour_ver\tour_lim\ttheir_sup\ttheir_req\ttheir_ver\ttheir_lim\texpect"]
    for name, o, t in cases():
        out.append(f"{name}\t{fmt(o)}\t{fmt(t)}\t{evaluate(o, t)}")
    return "\n".join(out) + "\n"


def main(argv):
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag
    # and exit 0, which a runner would score as a pass (nv-stx7's review of #422, F4).
    if len(argv) == 3 and argv[1] == "--check" and not argv[2].startswith("-"):
        with open(argv[2], encoding="utf-8") as f:
            if f.read() != render():
                print("cases.tsv differs from the reference", file=sys.stderr)
                return 1
        print(f"ok: {len(cases())} cases")
        return 0
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "w", encoding="utf-8") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
