#!/usr/bin/env python3
"""Independent reference for SEAM-09 PayloadChannelBind v1 (§3.13, §3.15): golden vectors for CT-TR-58
(crates/nv-stx-transport/tests/ct_tr_58_payload_channel_bind.rs).

Written from the table in schemas/formats/payload-channel-bind.v1.md, not from the Rust codec:
64 bytes, integers little-endian; magic "NVCB", bind_version u16 = 1, frame_len u16 = 64, header_versions u32 (bit n =
window-header version n + 1; bit 0 required, other bits ignored), reserved u32 = 0, namespace = the 16 raw SEAM-02
NamespaceId bytes (never all-zero), token = the 32 PayloadChannelToken bytes (never all-zero).
The receiver refuses, for the first failing check: Short (< 64 bytes), Trailing (> 64 bytes), BadMagic,
UnknownVersion, BadFrameLen, ReservedNonZero, NoCommonHeaderVersion, ZeroNamespace, ZeroToken.

Output: one case per line, tab-separated: name, frame hex, expectation. The expectation is
`ok namespace=<32 hex> token=<64 hex> header_versions=<decimal>` or `err <Reason>`.
Print:      python3 -I tools/fixture-ref/payload_channel_bind.py --print
Regenerate: python3 -I tools/fixture-ref/payload_channel_bind.py schemas/formats/fixtures/payload-channel-bind.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/payload_channel_bind.py --check schemas/formats/fixtures/payload-channel-bind.v1/cases.tsv
"""
import struct
import sys

LEN = 64
NS = bytes.fromhex("0192f1c4a7d84e3b9c2d5e6f70819a2b")
TOKEN = bytes(range(0x20, 0x40))  # 32 distinct non-zero bytes


def frame(magic=b"NVCB", ver=1, flen=64, hv=1, reserved=0, ns=NS, token=TOKEN):
    b = struct.pack("<4sHHII", magic, ver, flen, hv, reserved) + ns + token
    assert len(b) == LEN
    return b


def ok(ns=NS, token=TOKEN, hv=1):
    return f"ok namespace={ns.hex()} token={token.hex()} header_versions={hv}"


def cases():
    c = []

    def add(name, b, expect):
        c.append((name, b, expect))

    # PRESERVE
    add("plain", frame(), ok())
    add("extra-header-versions", frame(hv=0xFFFFFFFF), ok(hv=0xFFFFFFFF))
    add("max-bytes", frame(ns=b"\xff" * 16, token=b"\xff" * 32), ok(ns=b"\xff" * 16, token=b"\xff" * 32))
    add("one-byte-ids", frame(ns=b"\x00" * 15 + b"\x01", token=b"\x00" * 31 + b"\x01"),
        ok(ns=b"\x00" * 15 + b"\x01", token=b"\x00" * 31 + b"\x01"))
    # DENY: one case per refusal, on an otherwise valid frame, in the documented order.
    add("empty", b"", "err Short")
    add("short", frame()[:63], "err Short")
    add("trailing", frame() + b"\x00", "err Trailing")
    add("followed-by-window", frame() + b"NVTW", "err Trailing")
    add("bad-magic", frame(magic=b"NVCX"), "err BadMagic")
    add("probe-magic", frame(magic=b"NVPB"), "err BadMagic")
    add("unknown-version", frame(ver=2), "err UnknownVersion")
    add("version-zero", frame(ver=0), "err UnknownVersion")
    add("bad-frame-len", frame(flen=128), "err BadFrameLen")
    add("frame-len-short", frame(flen=48), "err BadFrameLen")
    add("reserved-nonzero", frame(reserved=0x01000000), "err ReservedNonZero")
    add("reserved-low-byte", frame(reserved=1), "err ReservedNonZero")
    add("no-v1", frame(hv=0x2), "err NoCommonHeaderVersion")
    add("header-versions-zero", frame(hv=0), "err NoCommonHeaderVersion")
    add("zero-namespace", frame(ns=b"\x00" * 16), "err ZeroNamespace")
    add("zero-token", frame(token=b"\x00" * 32), "err ZeroToken")
    # ORDER: several defects at once report the first in the documented order.
    add("order-magic-before-version", frame(magic=b"XXXX", ver=9, hv=0), "err BadMagic")
    add("order-version-before-reserved", frame(ver=3, reserved=7, ns=b"\x00" * 16), "err UnknownVersion")
    add("order-namespace-before-token", frame(ns=b"\x00" * 16, token=b"\x00" * 32), "err ZeroNamespace")
    return c


def render():
    lines = [
        "# SEAM-09 PayloadChannelBind v1 golden cases (CT-TR-58), written by tools/fixture-ref/payload_channel_bind.py",
        "# name\tframe_hex\texpect",
    ]
    for name, b, expect in cases():
        lines.append(f"{name}\t{b.hex()}\t{expect}")
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) == 2 and argv[1] == "--print":
        sys.stdout.write(render())
        return 0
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
