#!/usr/bin/env python3
"""Independent reference for the SEAM-08 `nvrpc/1` frame header (§3.3): golden vectors for CT-RPC-01 (crates/nv-stx-rpc).

Written from the SEAM-08 §3.3 tables, not from the Rust code: 24 bytes, big-endian; magic "NVRP", frame_version 1,
frame_type (0x01 HELLO, 0x02 HELLO_ACK, 0x10 REQUEST, 0x11 RESPONSE, 0x12 EVENT, 0x20 CANCEL, 0x21 STREAM_CREDIT,
0x30 PING, 0x31 PONG, 0x40 GOAWAY, 0x41 SESSION_ERROR), flags u16 (0x0001 END_STREAM, only on a stream frame on a
non-zero stream; 0x0002 INLINE_PAYLOAD, only on REQUEST and RESPONSE and only with the feature inline.small-payload;
SEAM-08 0.2), stream_id u64 (0 for session frames; non-zero for stream frames; either for
STREAM_CREDIT), body_len u32 (<= the negotiated max_frame_body, clamped to the 1 MiB hard cap), reserved u32 = 0.
Checks run in offset order (magic, version, type, flags, stream class, body_len, reserved) and stop at the first
failure (plan PLANS/implementation/notes/WP-D0-16-P3a-nvrpc-frame.md §2.1).

Output: one case per line, tab-separated: name, max_body, inline (0/1), header hex, expectation. The expectation is
`ok type=.. flags=.. stream_id=.. body_len=..` (decimal) or `err <Reason>`.
Regenerate: python3 -I tools/fixture-ref/nvrpc_frame.py schemas/rpc/v1/fixtures/frame-header.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/nvrpc_frame.py --check schemas/rpc/v1/fixtures/frame-header.v1/cases.tsv
"""
import struct
import sys

HARD = 1 << 20
DEFAULT = 64 * 1024
SESSION = {0x01, 0x02, 0x03, 0x30, 0x31, 0x40, 0x41}  # 0x03 HELLO_FINISH since SEAM-08 0.9
STREAM = {0x10, 0x11, 0x12, 0x20}
EITHER = {0x21}
TYPES = SESSION | STREAM | EITHER


def header(t=0x10, flags=0, sid=1, blen=0, magic=b"NVRP", ver=1, reserved=0):
    return struct.pack(">4sBBHQII", magic, ver, t, flags, sid, blen, reserved)


def reference_decode(h, max_body, inline):
    """The rule table, read independently of the Rust decoder."""
    if len(h) != 24:
        return "err Short"
    magic, ver, t, flags, sid, blen, reserved = struct.unpack(">4sBBHQII", h)
    if magic != b"NVRP":
        return "err BadMagic"
    if ver != 1:
        return "err VersionUnsupported"
    if t not in TYPES:
        return "err UnknownType"
    allowed = 0x0001 | (0x0002 if inline else 0)
    if flags & ~allowed & 0xFFFF:
        return "err UndefinedFlags"
    # SEAM-08 0.2 §3.3: END_STREAM is defined only on a stream frame on a non-zero stream (never on a session frame or
    # on STREAM_CREDIT for stream 0); INLINE_PAYLOAD only on REQUEST and RESPONSE.
    if flags & 0x0001 and (t in SESSION or sid == 0):
        return "err UndefinedFlags"
    if flags & 0x0002 and t not in (0x10, 0x11):
        return "err UndefinedFlags"
    if (t in SESSION and sid != 0) or (t in STREAM and sid == 0):
        return "err WrongStream"
    if blen > min(max_body, HARD):
        return "err BodyTooLarge"
    if reserved != 0:
        return "err ReservedNonZero"
    return f"ok type={t} flags={flags} stream_id={sid} body_len={blen}"


def cases():
    c = []
    add = lambda name, h, mb=DEFAULT, inline=0: c.append((name, mb, inline, h))
    # one valid case per frame type
    add("hello", header(0x01, sid=0, blen=512))
    add("hello-ack", header(0x02, sid=0, blen=300))
    add("request-initiator", header(0x10, sid=1, blen=1024))
    add("request-acceptor", header(0x10, sid=2, blen=64))
    add("response-end-stream", header(0x11, flags=0x0001, sid=0x0102030405060708, blen=200))
    add("event", header(0x12, sid=7, blen=48))
    add("cancel", header(0x20, sid=9, blen=10))
    add("stream-credit-session", header(0x21, sid=0, blen=4))
    add("stream-credit-stream", header(0x21, sid=11, blen=4))
    add("ping", header(0x30, sid=0, blen=8))
    add("pong", header(0x31, sid=0, blen=8))
    add("goaway", header(0x40, sid=0, blen=20))
    add("session-error", header(0x41, sid=0, blen=100))
    add("empty-body", header(0x12, sid=3, blen=0))
    add("max-stream-id", header(0x12, sid=0xFFFFFFFFFFFFFFFF, blen=1))
    # body bounds
    add("body-at-default-cap", header(0x10, sid=1, blen=DEFAULT))
    add("body-over-default-cap", header(0x10, sid=1, blen=DEFAULT + 1))
    add("body-at-negotiated-cap", header(0x10, sid=1, blen=200_000), mb=200_000)
    add("body-at-hard-cap", header(0x10, sid=1, blen=HARD), mb=HARD)
    add("body-over-hard-cap-clamped", header(0x10, sid=1, blen=HARD + 1), mb=0xFFFFFFFF)
    add("body-max-u32", header(0x10, sid=1, blen=0xFFFFFFFF), mb=0xFFFFFFFF)
    add("max-body-zero-empty", header(0x30, sid=0, blen=0), mb=0)
    add("max-body-zero-one", header(0x30, sid=0, blen=1), mb=0)
    # flags
    add("inline-with-feature", header(0x10, flags=0x0002, sid=1, blen=100), inline=1)
    add("inline-and-end-with-feature", header(0x10, flags=0x0003, sid=1, blen=100), inline=1)
    add("inline-without-feature", header(0x10, flags=0x0002, sid=1, blen=100))
    add("undefined-flag-0004", header(0x10, flags=0x0004, sid=1, blen=100), inline=1)
    add("undefined-flag-8000", header(0x10, flags=0x8000, sid=1, blen=100))
    add("end-stream-on-session-frame", header(0x40, flags=0x0001, sid=0, blen=20))
    # SEAM-08 0.2 §3.3 flag scope
    add("end-stream-on-hello", header(0x01, flags=0x0001, sid=0, blen=10))
    add("end-stream-on-credit-stream-0", header(0x21, flags=0x0001, sid=0, blen=4))
    add("end-stream-on-credit-stream-3", header(0x21, flags=0x0001, sid=3, blen=4))
    add("end-stream-on-event", header(0x12, flags=0x0001, sid=3, blen=4))
    add("end-stream-on-cancel", header(0x20, flags=0x0001, sid=3, blen=4))
    add("inline-on-response", header(0x11, flags=0x0002, sid=3, blen=4), inline=1)
    add("inline-on-event", header(0x12, flags=0x0002, sid=3, blen=4), inline=1)
    add("inline-on-ping", header(0x30, flags=0x0002, sid=0, blen=8), inline=1)
    add("inline-on-cancel", header(0x20, flags=0x0002, sid=5, blen=4), inline=1)
    # stream class
    add("hello-on-stream", header(0x01, sid=1, blen=10))
    # SEAM-08 0.9: HELLO_FINISH is a session frame (stream 0 only, no flags)
    add("hello-finish-on-stream-0", header(0x03, sid=0, blen=72))
    add("hello-finish-on-stream", header(0x03, sid=1, blen=72))
    add("end-stream-on-hello-finish", header(0x03, flags=0x0001, sid=0, blen=72))
    add("ping-on-stream", header(0x30, sid=2, blen=8))
    add("request-on-stream-0", header(0x10, sid=0, blen=10))
    add("cancel-on-stream-0", header(0x20, sid=0, blen=10))
    # header fields
    add("bad-magic", header(magic=b"NVWK"))
    add("bad-magic-lowercase", header(magic=b"nvrp"))
    add("version-0", header(ver=0))
    add("version-2", header(ver=2))
    add("unknown-type-00", header(0x00, sid=0))
    add("unknown-type-13", header(0x13, sid=1))
    add("unknown-type-ff", header(0xFF, sid=1))
    add("reserved-nonzero", header(reserved=1))
    add("reserved-high-bit", header(reserved=0x80000000))
    # first failure wins
    add("bad-magic-and-version", header(magic=b"XXXX", ver=9))
    add("version-and-type", header(0xEE, ver=3))
    add("flags-and-stream", header(0x01, flags=0x0010, sid=5))
    add("stream-and-body", header(0x10, sid=0, blen=DEFAULT + 1))
    add("body-and-reserved", header(0x10, sid=1, blen=DEFAULT + 1, reserved=7))
    return c


def render():
    out = ["# name\tmax_body\tinline\theader\texpect"]
    for name, mb, inline, h in cases():
        out.append(f"{name}\t{mb}\t{inline}\t{h.hex()}\t{reference_decode(h, mb, inline)}")
    return "\n".join(out) + "\n"


def main(argv):
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag
    # and exit 0 (nv-stx7's #432 advisory (a)).
    if len(argv) == 3 and argv[1] == "--check" and not argv[2].startswith("-"):
        with open(argv[2], encoding="utf-8") as f:
            have = f.read()
        if have != render():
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
