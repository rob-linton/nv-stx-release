#!/usr/bin/env python3
"""Independent reference for the SEAM-08 0.3 nvrpc/1 session bodies GOAWAY, PING/PONG and STREAM_CREDIT
(schemas/rpc/v1/envelope.proto): golden fixtures for CT-RPC-01 (session-body half) in crates/nv-stx-rpc.

Written from the protobuf encoding rules and envelope.proto, not from prost or the Rust code: GoAway is
{uint64 last_accepted_stream = 1; uint32 reason = 2; uint32 drain_budget_ms = 3}, Ping is {fixed64 nonce = 1},
Credit is {uint32 events = 1}. A field equal to zero is omitted (proto3); fields go in ascending tag order. The Rust
side decodes every case, compares the fields, and re-encodes byte for byte.

Output: one case per line, tab-separated: name, message (goaway | ping | credit), body hex, field values (decimal,
comma-separated, in tag order).
Regenerate: python3 -I tools/fixture-ref/nvrpc_session.py schemas/rpc/v1/fixtures/session.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/nvrpc_session.py --check schemas/rpc/v1/fixtures/session.v1/cases.tsv
"""
import struct
import sys


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(tag, v):
    return varint(tag << 3 | 0) + varint(v) if v else b""


def f_fixed64(tag, v):
    return varint(tag << 3 | 1) + struct.pack("<Q", v) if v else b""


def goaway(last, reason, budget):
    return f_varint(1, last) + f_varint(2, reason) + f_varint(3, budget)


def ping(nonce):
    return f_fixed64(1, nonce)


def credit(events):
    return f_varint(1, events)


def cases():
    return [
        ("goaway-drain", "goaway", goaway(7, 1, 30000), (7, 1, 30000)),
        ("goaway-none-accepted", "goaway", goaway(0, 2, 5000), (0, 2, 5000)),
        ("goaway-cap-key-rotation", "goaway", goaway(2**64 - 1, 3, 0), (2**64 - 1, 3, 0)),
        ("goaway-revoked-max-budget", "goaway", goaway(4096, 4, 2**32 - 1), (4096, 4, 2**32 - 1)),
        ("goaway-empty", "goaway", goaway(0, 0, 0), (0, 0, 0)),
        ("ping-one", "ping", ping(1), (1,)),
        ("ping-max", "ping", ping(2**64 - 1), (2**64 - 1,)),
        ("ping-pattern", "ping", ping(0x0102030405060708), (0x0102030405060708,)),
        ("credit-one", "credit", credit(1), (1,)),
        ("credit-16", "credit", credit(16), (16,)),
        ("credit-max", "credit", credit(2**32 - 1), (2**32 - 1,)),
    ]


def render():
    out = ["# name\tmessage\tbody\tfields"]
    for name, msg, body, fields in cases():
        out.append(f"{name}\t{msg}\t{body.hex()}\t{','.join(str(v) for v in fields)}")
    return "\n".join(out) + "\n"


def main(argv):
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag.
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
