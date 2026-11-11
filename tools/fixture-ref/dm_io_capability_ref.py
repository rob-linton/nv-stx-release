#!/usr/bin/env python3
"""Independent reference for SEAM-05 §3.15 / SEAM-02 §3.16a: the DM-CBE/1 encoding of `IoCapabilityFields` (struct
code 0x0501, version 1), the SEAM-14 CapBody.io slot (S4.6 slice 3; nv-stx's ruling of 9 November 2026). Written
from the ruling's text with its own writer (struct.pack, big-endian), not from the Rust code. Golden vectors for
crates/nv-stx-types.

Encoding:
  struct code u16 (0x0501) | schema version u16 (1)
  lock_token_fp: presence byte (0 = none, 1 = present) | 32 raw bytes when present
So 5 bytes without a fingerprint, 37 with one.

Error names: a struct code other than 0x0501 and a version other than 1 are `UnsupportedSchema`; a presence byte
other than 0/1, a short input and a trailing byte are `MalformedEncoding`. Every refusal is AUZ_CAPABILITY_INVALID at
the holder (fail closed).

Format of the vectors file:
  [case <name>]
  type=io
  bytes=<hex>
  expect=ok | expect=err=<DomainError variant name>

Run: python3 -I tools/fixture-ref/dm_io_capability_ref.py [--print | --check]
"""

import hashlib
import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-types", "tests",
                   "vectors", "io-capability-fields-v1.txt")

STRUCT_CODE = 0x0501
VERSION = 1

# a fingerprint as the lb computes one: SHA-256 over 210 token bytes (here a fixed pattern, not a real token)
FP = hashlib.sha256(bytes(i % 251 for i in range(210))).digest()


def u16(v):
    return struct.pack(">H", v)


def fields(fp, code=STRUCT_CODE, version=VERSION, presence=None):
    head = u16(code) + u16(version)
    if fp is None:
        return head + bytes([0 if presence is None else presence])
    return head + bytes([1 if presence is None else presence]) + fp


def cases():
    ok_none = fields(None)
    ok_some = fields(FP)
    assert len(ok_none) == 5 and len(ok_some) == 37
    c = []
    # PRESERVE
    c.append(("ok-none", ok_none, "ok"))
    c.append(("ok-fp", ok_some, "ok"))
    # DENY, one defect each
    c.append(("err-version-2", fields(FP, version=2), "err=UnsupportedSchema"))
    c.append(("err-version-0", fields(None, version=0), "err=UnsupportedSchema"))
    c.append(("err-code-0502", fields(FP, code=0x0502), "err=UnsupportedSchema"))
    c.append(("err-code-0201", fields(None, code=0x0201), "err=UnsupportedSchema"))
    c.append(("err-presence-2", fields(FP, presence=2), "err=MalformedEncoding"))
    c.append(("err-presence-ff-none", fields(None, presence=0xFF), "err=MalformedEncoding"))
    c.append(("err-fp-short", ok_some[:-1], "err=MalformedEncoding"))
    c.append(("err-no-presence", ok_none[:-1], "err=MalformedEncoding"))
    c.append(("err-trailing-after-fp", ok_some + b"\x00", "err=MalformedEncoding"))
    c.append(("err-trailing-after-none", ok_none + b"\x00", "err=MalformedEncoding"))
    c.append(("err-empty", b"", "err=MalformedEncoding"))
    return c


def render():
    lines = [
        "# SEAM-05 §3.15 / SEAM-02 §3.16a: DM-CBE of IoCapabilityFields (0x0501 v1),",
        "# written by tools/fixture-ref/dm_io_capability_ref.py.",
    ]
    for name, raw, expect in cases():
        lines += [f"[case {name}]", "type=io", f"bytes={raw.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: dm_io_capability_ref.py --print | --check", file=sys.stderr)
        return 2
    text = render()
    if argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    with open(OUT, encoding="utf-8") as f:
        have = f.read()
    if have != text:
        print(f"MISMATCH: {OUT} differs from the reference", file=sys.stderr)
        return 1
    print(f"ok: {OUT} reproduced ({text.count('[case ')} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
