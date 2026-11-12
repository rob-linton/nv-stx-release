#!/usr/bin/env python3
"""Independent reference for the nvpv/1 golden fixtures (SEAM-16 0.17 §3.19.5; schemas/rpc/ext-provider/v1/channel.proto).

A hand-written protobuf encoder, from the .proto text and the protobuf wire format (varint, length-delimited), sharing
no code with prost, which the Rust side uses. Fields are written in field-number order and default values (0, "",
empty bytes, empty repeated) are omitted, as proto3 encoders do, so the output is canonical and the Rust encoder must
produce the same bytes. The frame headers follow the nvwk/1 layout with magic "NVPV" (24 bytes, big-endian).

  nvpv_ref.py            print `<fixture path> <hex>` for every fixture
  nvpv_ref.py --check    compare every fixture file under schemas/rpc/fixtures/ext-provider/ with this script's bytes
"""

import os
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FIX = os.path.join(ROOT, "schemas", "rpc", "fixtures", "ext-provider")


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


def key(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, n):
    return key(field, 0) + varint(n) if n else b""


def f_bytes(field, b):
    return key(field, 2) + varint(len(b)) + b if b else b""


def f_str(field, s):
    return f_bytes(field, s.encode())


def f_msg(field, m):
    # an embedded message is written even when empty only if present; callers pass only present messages
    return key(field, 2) + varint(len(m)) + m


def f_packed(field, nums):
    if not nums:
        return b""
    body = b"".join(varint(n) for n in nums)
    return key(field, 2) + varint(len(body)) + body


def family_offer(fid, major, minor):
    return f_str(1, fid) + f_varint(2, major) + f_varint(3, minor)


def hello():
    return (
        f_bytes(1, bytes([7] * 32))
        + f_msg(2, family_offer("nv-stx.other.v1", 1, 0))
        + f_msg(2, family_offer("nv-stx.test.echo.v1", 1, 2))
        + f_str(3, "svc:test-echo")
        + f_varint(4, 1)
        + f_varint(5, 1)
    )


def hello_ack():
    return f_packed(1, [1]) + f_varint(2, 262144) + f_varint(3, 4) + f_varint(4, 1)


def dispatch():
    body = b"challenge"
    return (
        f_varint(1, 1)
        + f_varint(2, 1)
        + f_varint(3, 1)
        + f_varint(4, 5000)
        + f_bytes(5, bytes(16))
        + f_bytes(6, bytes(32))
        + f_varint(7, len(body))
        + f_bytes(8, body)
    )


def dispatch_result():
    body = b"challenge"
    return f_varint(2, len(body)) + f_bytes(3, body)


def config_apply():
    # S4.22 S2b-2: family 0, generation 3, body "sinks"
    return f_varint(2, 3) + f_bytes(3, b"sinks")


def request():
    # a REQUEST carries the Dispatch header: family 0, method 1, request 1, deadline 5000 ms, correlation 00..01
    body = b"status"
    return (
        f_varint(2, 1)
        + f_varint(3, 1)
        + f_varint(4, 5000)
        + f_bytes(5, bytes(15) + b"\x01")
        + f_bytes(6, bytes(32))
        + f_varint(7, len(body))
        + f_bytes(8, body)
    )


def header(frame_type, flags, stream, body_len, magic=b"NVPV", version=1, reserved=0):
    return magic + bytes([version, frame_type]) + struct.pack(">HQII", flags, stream, body_len, reserved)


def fixtures():
    return {
        "messages.v1/hello.hex": hello(),
        "messages.v1/hello-ack.hex": hello_ack(),
        "messages.v1/dispatch.hex": dispatch(),
        "messages.v1/dispatch-result.hex": dispatch_result(),
        "messages.v1/config-apply.hex": config_apply(),
        "messages.v1/request.hex": request(),
        "frame-header.v1/dispatch-stream-1.hex": header(0x10, 0, 1, len(dispatch())),
        "frame-header.v1/config-apply-stream-0.hex": header(0x08, 0, 0, len(config_apply())),
        "frame-header.v1/request-stream-2.hex": header(0x14, 0, 2, len(request())),
        "frame-header.v1/bad-magic-nvwk.hex": header(0x10, 0, 1, 16, magic=b"NVWK"),
        "frame-header.v1/hello-over-64k.hex": header(0x01, 0, 0, 64 * 1024 + 1),
        "frame-header.v1/undefined-flag.hex": header(0x10, 0x0004, 1, 16),
    }


def main():
    fx = fixtures()
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        bad = 0
        for rel, want in fx.items():
            path = os.path.join(FIX, rel)
            try:
                got = bytes.fromhex(open(path).read().split()[0])
            except (OSError, ValueError, IndexError) as e:
                print(f"MISSING or unreadable {rel}: {e}")
                bad += 1
                continue
            if got != want:
                print(f"DIFFERS {rel}")
                bad += 1
        print(f"nvpv_ref: {len(fx)} fixtures, {bad} bad")
        return 1 if bad else 0
    for rel, b in fx.items():
        print(rel, b.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
