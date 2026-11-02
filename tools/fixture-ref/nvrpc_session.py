#!/usr/bin/env python3
"""Independent reference for the SEAM-08 0.3 nvrpc/1 session bodies GOAWAY, PING/PONG and STREAM_CREDIT
(schemas/rpc/v1/envelope.proto): golden fixtures for CT-RPC-01 (session-body half) in crates/nv-stx-rpc.

Written from the protobuf encoding rules and envelope.proto, not from prost or the Rust code: GoAway is
{uint64 last_accepted_stream = 1; uint32 reason = 2; uint32 drain_budget_ms = 3}, Ping is {fixed64 nonce = 1},
Credit is {uint32 events = 1}. SEAM-08 0.4 adds SessionError {uint32 status = 1; nvstx.errors.v1.ErrorStatus error = 2}
(the ErrorStatus fields are SEAM-20's error-status.v1.proto). A field equal to zero is omitted (proto3), and a present
nested message is written even when empty. Fields go in ascending tag order. The Rust side decodes every case,
compares the fields, and re-encodes byte for byte.

Output: one case per line, tab-separated: name, message (goaway | ping | credit | session_error), body hex, field
values (decimal, comma-separated, in tag order; for session_error: status, then the error's code, kind, retry, effect
and 1 if the error is present).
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


# SEAM-08 0.4: SESSION_ERROR { uint32 status = 1; nvstx.errors.v1.ErrorStatus error = 2; }, with the ErrorStatus fields
# of schemas/errors/error-status.v1.proto used here: fixed32 code = 1, uint32 kind = 2, retry = 3, effect = 4,
# string guard = 5, string message_id = 11. A present nested message is written even when empty.
def f_fixed32(tag, v):
    return varint(tag << 3 | 5) + struct.pack("<I", v) if v else b""


def f_len(tag, data):
    return varint(tag << 3 | 2) + varint(len(data)) + data


def f_str(tag, s):
    return f_len(tag, s.encode()) if s else b""


def error_status(code, kind, retry, effect, guard="", message_id=""):
    return (f_fixed32(1, code) + f_varint(2, kind) + f_varint(3, retry) + f_varint(4, effect) + f_str(5, guard)
            + f_str(11, message_id))


def session_error(status, error):
    return f_varint(1, status) + (b"" if error is None else f_len(2, error))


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
        # fields: status, then the error's code, kind, retry, effect and whether an error is present
        ("session-error-protocol-violation", "session_error",
         session_error(21, error_status(0x1400001C, 5, 1, 1, message_id="err.malformed_message")),
         (21, 0x1400001C, 5, 1, 1, 1)),
        ("session-error-deadline-with-guard", "session_error",
         session_error(9, error_status(0x14000003, 39, 3, 1, guard="rpc.hello_timeout",
                                       message_id="err.deadline_exceeded")),
         (9, 0x14000003, 39, 3, 1, 1)),
        ("session-error-no-error", "session_error", session_error(22, None), (22, 0, 0, 0, 0, 0)),
        ("session-error-empty-error", "session_error", session_error(23, b""), (23, 0, 0, 0, 0, 1)),
        ("session-error-unknown-status", "session_error",
         session_error(99, error_status(0x14000001, 44, 1, 1, message_id="err.internal")),
         (99, 0x14000001, 44, 1, 1, 1)),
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
