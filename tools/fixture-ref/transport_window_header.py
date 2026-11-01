#!/usr/bin/env python3
"""Independent reference for SEAM-09 window header v1 (§3.13): golden vectors for CT-TR-05 (crates/nv-stx-transport).

Written from the SEAM-09 §3.13 table, not from the Rust code: 48 bytes, little-endian; magic "NVTW", header_version 1,
flags (bits 0-7 required: b0 END_OF_STREAM, b1 ABORT, b2 LOAN, b3 HAS_CRC; bits 8-15 optional), stream_id u64,
execution_gen u64, window_seq u32, class u16 (SEAM-02 payload class 0x0401-0x0404), header_len u16 = 48,
logical_offset u64, payload_len u32 (<= negotiated window <= 16 MiB), crc32c u32 (0 when HAS_CRC is clear).
The reject order is the one in schemas/formats/transport-window-header.v1.md.

Output: one case per line, tab-separated: name, negotiated window, header hex, expectation. The expectation is
`ok flags=.. stream_id=.. execution_gen=.. window_seq=.. class=.. logical_offset=.. payload_len=.. crc32c=..` (all
decimal) or `err <Reason>`.
Regenerate: python3 -I tools/fixture-ref/transport_window_header.py schemas/formats/fixtures/transport-window-header.v1/cases.tsv
"""
import struct
import sys

MIB16 = 16 << 20


def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF


assert crc32c(b"123456789") == 0xE3069283


def header(flags=0, stream_id=7, gen=3, seq=0, cls=0x0401, hlen=48, off=0, plen=4096, crc=0, magic=b"NVTW", ver=1):
    return struct.pack("<4sHHQQIHHQII", magic, ver, flags, stream_id, gen, seq, cls, hlen, off, plen, crc)


def ok(**f):
    keys = ["flags", "stream_id", "execution_gen", "window_seq", "class", "logical_offset", "payload_len", "crc32c"]
    return "ok " + " ".join(f"{k}={f[k]}" for k in keys)


cases = []


def add(name, window, b, expect):
    assert len(b) == 48 or name == "short", name
    cases.append((name, window, b.hex(), expect))


payload = bytes(range(256)) * 16  # 4096 bytes
pc = crc32c(payload)
base = dict(stream_id=7, execution_gen=3, window_seq=0, logical_offset=0, payload_len=4096)
add("plain", MIB16, header(), ok(flags=0, **base, **{"class": 0x0401}, crc32c=0))
add("has-crc", MIB16, header(flags=0x0008, crc=pc), ok(flags=8, **base, **{"class": 0x0401}, crc32c=pc))
add("end-of-stream", MIB16, header(flags=0x0001, seq=5, off=5 * 4096, cls=0x0402),
    ok(flags=1, stream_id=7, execution_gen=3, window_seq=5, logical_offset=5 * 4096, payload_len=4096,
       **{"class": 0x0402}, crc32c=0))
add("abort-empty", MIB16, header(flags=0x0002, plen=0, cls=0x0404),
    ok(flags=2, stream_id=7, execution_gen=3, window_seq=0, logical_offset=0, payload_len=0, **{"class": 0x0404},
       crc32c=0))
add("optional-bit-ignored", MIB16, header(flags=0x8000), ok(flags=0x8000, **base, **{"class": 0x0401}, crc32c=0))
add("max-window", MIB16, header(plen=MIB16, cls=0x0403),
    ok(flags=0, stream_id=7, execution_gen=3, window_seq=0, logical_offset=0, payload_len=MIB16, **{"class": 0x0403},
       crc32c=0))
add("max-fields", MIB16, header(stream_id=2**64 - 1, gen=2**64 - 1, seq=2**32 - 1, off=2**64 - 1, plen=1),
    ok(flags=0, stream_id=2**64 - 1, execution_gen=2**64 - 1, window_seq=2**32 - 1, logical_offset=2**64 - 1,
       payload_len=1, **{"class": 0x0401}, crc32c=0))
# Negative fixtures, one per reject reason, in the documented order.
add("short", MIB16, header()[:47], "err Short")
add("bad-magic", MIB16, header(magic=b"NVTX"), "err BadMagic")
add("unknown-version", MIB16, header(ver=2), "err UnknownVersion")
add("version-zero", MIB16, header(ver=0), "err UnknownVersion")
add("bad-header-len", MIB16, header(hlen=64), "err BadHeaderLen")
add("unknown-required-bit4", MIB16, header(flags=0x0010), "err UnknownRequiredFlag")
add("unknown-required-bit7", MIB16, header(flags=0x0080), "err UnknownRequiredFlag")
add("class-zero", MIB16, header(cls=0x0000), "err BadClass")
add("class-below-family", MIB16, header(cls=0x0400), "err BadClass")
add("class-above-family", MIB16, header(cls=0x0405), "err BadClass")
add("class-other-family", MIB16, header(cls=0x0501), "err BadClass")
add("oversize-negotiated", 65536, header(plen=65537), "err Oversize")
add("oversize-16mib", MIB16, header(plen=MIB16 + 1), "err Oversize")
add("crc-without-flag", MIB16, header(crc=1), "err CrcWithoutFlag")
# Order: several defects at once report the first in the documented order.
add("order-version-before-flags", MIB16, header(ver=9, flags=0x0010, cls=0), "err UnknownVersion")
add("order-flags-before-class", MIB16, header(flags=0x0020, cls=0), "err UnknownRequiredFlag")

with open(sys.argv[1], "w") as f:
    f.write("# SEAM-09 window header v1 golden cases (CT-TR-05), written by tools/fixture-ref/transport_window_header.py\n")
    f.write("# name\twindow\theader_hex\texpect\n")
    for name, window, hx, expect in cases:
        f.write(f"{name}\t{window}\t{hx}\t{expect}\n")
print(f"{len(cases)} cases")
